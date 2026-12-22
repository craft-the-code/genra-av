//! PDF: which actions and objects a document declares, counted the way pdfid does (names with
//! `#xx` escapes decoded, so `/J#61vaScript` still counts as `/JavaScript`). A PDF reader runs
//! JavaScript, opens links, launches programs and drops attachments only through these names.
//! Compressed object streams are opened too (Flate only, size-capped): modern PDFs keep most
//! dictionaries there, and malware hides its actions there on purpose.

use crate::rules::Severity;
use crate::Finding;
use serde::Serialize;
use std::io::Read;

/// Most bytes of decompressed object streams read per file.
const INFLATE_BUDGET: usize = 32 * 1024 * 1024;
const MAX_OBJSTM: usize = 256;
/// Most places looked at for an object stream: "/ObjStm" with no stream after it costs a search.
const MAX_OBJSTM_TRIES: usize = 20_000;

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct Keys {
    pub pages: u32,
    pub objects: u32,
    pub obj_streams: u32,
    pub javascript: u32,
    pub js: u32,
    pub open_action: u32,
    pub additional_actions: u32,
    pub launch: u32,
    pub embedded_file: u32,
    pub uri: u32,
    pub submit_form: u32,
    pub goto_remote: u32,
    pub rich_media: u32,
    pub xfa: u32,
    pub acroform: u32,
    pub encrypt: u32,
    /// Names written with `#xx` escapes: readers accept them, honest writers never need them.
    pub escaped_names: u32,
    /// Distinct program names in /F and /UF strings: launched or attached (.exe, .js, .hta, ...).
    pub program_targets: u32,
}

pub fn is_pdf(b: &[u8]) -> bool {
    b.starts_with(b"%PDF") || b.get(..1024).is_some_and(|h| memchr::memmem::find(h, b"%PDF-").is_some())
}

const PROGRAM_EXT: &[&str] = &[".exe", ".scr", ".js", ".jse", ".vbs", ".vbe", ".hta", ".bat", ".cmd", ".ps1", ".lnk", ".msi", ".jar", ".wsf", ".cpl"];

fn count_names(b: &[u8], k: &mut Keys) {
    let mut i = 0;
    while let Some(p) = memchr::memchr(b'/', &b[i..]) {
        let start = i + p + 1;
        let mut end = start;
        while end < b.len() && end - start < 64 && !b" \t\r\n\x0c\0/<>[]()%{}".contains(&b[end]) {
            end += 1;
        }
        i = end.max(start);
        let raw = &b[start..end];
        let escaped = raw.contains(&b'#');
        let name: Vec<u8> = if escaped {
            let mut v = Vec::with_capacity(raw.len());
            let mut j = 0;
            while j < raw.len() {
                if raw[j] == b'#'
                    && let Some(h) = raw.get(j + 1..j + 3).and_then(|h| std::str::from_utf8(h).ok()).and_then(|h| u8::from_str_radix(h, 16).ok()) {
                        v.push(h);
                        j += 3;
                        continue;
                    }
                v.push(raw[j]);
                j += 1;
            }
            v
        } else {
            raw.to_vec()
        };
        let hit = |n: &[u8]| name == n;
        let before = k.clone();
        if hit(b"Page") {
            k.pages += 1;
        } else if hit(b"ObjStm") {
            k.obj_streams += 1;
        } else if hit(b"JavaScript") {
            k.javascript += 1;
        } else if hit(b"JS") {
            k.js += 1;
        } else if hit(b"OpenAction") {
            k.open_action += 1;
        } else if hit(b"AA") {
            k.additional_actions += 1;
        } else if hit(b"Launch") {
            k.launch += 1;
        } else if hit(b"EmbeddedFile") || hit(b"EmbeddedFiles") {
            k.embedded_file += 1;
        } else if hit(b"URI") {
            k.uri += 1;
        } else if hit(b"SubmitForm") {
            k.submit_form += 1;
        } else if hit(b"GoToR") || hit(b"GoToE") {
            k.goto_remote += 1;
        } else if hit(b"RichMedia") {
            k.rich_media += 1;
        } else if hit(b"XFA") {
            k.xfa += 1;
        } else if hit(b"AcroForm") {
            k.acroform += 1;
        } else if hit(b"Encrypt") {
            k.encrypt += 1;
        }
        if escaped && *k != before {
            k.escaped_names += 1;
        }
    }
}

/// Distinct program-like names in `/F` and `/UF` strings (what Launch starts, what a file
/// specification attaches). Only those keys: page text and web addresses are strings too.
fn program_targets(b: &[u8]) -> u32 {
    let mut found = std::collections::HashSet::new();
    for close in memchr::memchr_iter(b')', b) {
        // The extension is checked first, so the search for the string's start is rarely needed.
        let tail = b[close.saturating_sub(300)..close].trim_ascii_end();
        if !PROGRAM_EXT.iter().any(|e| tail.len() >= e.len() && tail[tail.len() - e.len()..].eq_ignore_ascii_case(e.as_bytes())) {
            continue;
        }
        let Some(open) = memchr::memrchr(b'(', tail) else { continue };
        let key = tail[..open].trim_ascii_end();
        if (key.ends_with(b"/F") || key.ends_with(b"/UF")) && memchr::memmem::find(&tail[open..], b"://").is_none() {
            found.insert(tail[open + 1..].to_ascii_lowercase());
        }
        if found.len() >= 64 {
            break;
        }
    }
    found.len() as u32
}

/// Inflated bodies of `/Type /ObjStm` streams (Flate only), within the budget.
fn object_streams(b: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut budget = INFLATE_BUDGET;
    let mut i = 0;
    for _ in 0..MAX_OBJSTM_TRIES {
        if out.len() >= MAX_OBJSTM {
            break;
        }
        let Some(p) = memchr::memmem::find(&b[i..], b"/ObjStm") else { break };
        let at = i + p;
        i = at + 7;
        let Some(s) = memchr::memmem::find(&b[at..(at + 4096).min(b.len())], b"stream") else { continue };
        let mut body = at + s + 6;
        if b.get(body) == Some(&b'\r') {
            body += 1;
        }
        if b.get(body) == Some(&b'\n') {
            body += 1;
        }
        let Some(e) = memchr::memmem::find(&b[body..], b"endstream") else { break };
        let raw = &b[body..body + e];
        let mut z = flate2::read::ZlibDecoder::new(raw).take(budget as u64);
        let mut v = Vec::new();
        if z.read_to_end(&mut v).is_ok() || !v.is_empty() {
            budget = budget.saturating_sub(v.len());
            out.push(v);
        }
        i = body + e;
        if budget == 0 {
            break;
        }
    }
    out
}

pub fn keys(b: &[u8]) -> Keys {
    let mut k = Keys::default();
    if !is_pdf(b) {
        return k;
    }
    k.objects = memchr::memmem::find_iter(b, b" obj").count().min(u32::MAX as usize) as u32;
    count_names(b, &mut k);
    k.program_targets = program_targets(b);
    for s in object_streams(b) {
        count_names(&s, &mut k);
        k.program_targets += program_targets(&s);
    }
    k
}

fn finding(rule: &str, vi: &str, en: &str) -> Finding {
    Finding {
        rule: rule.into(),
        family: "pdf".into(),
        severity: Severity::Suspicious,
        message_vi: vi.into(),
        message_en: Some(en.into()),
        auto_quarantine: false,
    }
}

/// What a PDF reader would do on its own, or with one click, that ordinary documents never ask for.
/// Forms (`/AcroForm`) use JavaScript for field arithmetic, so JavaScript only counts against a
/// document when it runs as the file opens and there is no form for it to serve.
pub fn findings(b: &[u8]) -> Vec<Finding> {
    if !is_pdf(b) {
        return Vec::new();
    }
    let k = keys(b);
    let scripted = k.javascript + k.js > 0;
    let mut out = Vec::new();
    if k.launch > 0 {
        out.push(finding(
            "builtin.pdf_launch",
            "Tệp PDF có lệnh mở chương trình khác trên máy (Launch): tài liệu bình thường không làm vậy.",
            "The PDF asks the reader to start another program (Launch): ordinary documents never do.",
        ));
    }
    if scripted && k.open_action + k.additional_actions > 0 && k.acroform == 0 {
        out.push(finding(
            "builtin.pdf_javascript_on_open",
            "Tệp PDF chạy JavaScript ngay khi mở mà không có biểu mẫu nào cần đến: dấu hiệu tài liệu độc hại.",
            "The PDF runs JavaScript as it opens, with no form that would need it: a sign of a malicious document.",
        ));
    }
    if k.embedded_file > 0 && k.program_targets > 0 {
        out.push(finding(
            "builtin.pdf_embedded_program",
            "Tệp PDF đính kèm một chương trình hoặc script: đừng mở tệp đính kèm.",
            "The PDF carries a program or script as an attachment: do not open the attachment.",
        ));
    }
    // A one-page document whose only job is a link, encrypted with no password so the reader opens
    // it but a scanner sees no address: the shape of the link-phishing PDFs measured on 22/12.
    if k.pages <= 1 && k.objects <= 40 && k.uri > 0 && k.encrypt > 0 {
        out.push(finding(
            "builtin.pdf_hidden_link_lure",
            "Tệp PDF một trang chỉ để dẫn tới một đường link, và giấu đường link đó đi: dấu hiệu lừa đảo.",
            "A one-page PDF that exists to send you to a link, and hides the link from scanners: a phishing sign.",
        ));
    }
    if k.escaped_names > 0 && (scripted || k.launch + k.open_action + k.additional_actions + k.embedded_file > 0) {
        out.push(finding(
            "builtin.pdf_hidden_names",
            "Tệp PDF viết lệnh theo cách che giấu (tên mã hoá #xx): chỉ để qua mặt trình kiểm tra.",
            "The PDF spells its actions in a disguised way (#xx-escaped names): only done to slip past scanners.",
        ));
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Write;

    pub fn deflate(b: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(b).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn counts_actions_including_escaped_and_compressed_ones() {
        let inner = b"1 0 obj <</Type/Action/S/Launch/F(cmd.exe)>> endobj 2 0 obj <</S/JavaScript/JS(app.alert)>> endobj";
        let mut pdf = b"%PDF-1.7\n3 0 obj <</Type/Catalog/OpenAction 2 0 R/Pages 4 0 R>> endobj\n5 0 obj <</J#61vaScript 6 0 R>> endobj\n".to_vec();
        pdf.extend_from_slice(b"7 0 obj <</Type/ObjStm/N 2/First 8/Filter/FlateDecode>>\nstream\n");
        pdf.extend_from_slice(&deflate(inner));
        pdf.extend_from_slice(b"\nendstream endobj\n4 0 obj <</Type/Pages/Kids[8 0 R]>> endobj 8 0 obj <</Type/Page>> endobj\n%%EOF");
        let k = keys(&pdf);
        assert_eq!((k.open_action, k.javascript, k.js, k.launch, k.escaped_names, k.obj_streams), (1, 2, 1, 1, 1, 1));
        assert_eq!(k.program_targets, 1);
        assert_eq!(k.pages, 1);
    }

    #[test]
    fn program_targets_are_files_not_text_or_links() {
        let n = |b: &[u8]| program_targets(b);
        assert_eq!(n(b"<</F(a.exe)>> <</UF (B.JS )>> <</F(a.EXE)>>"), 2);
        assert_eq!(n(b"BT (run setup.exe) Tj ET <</S/URI/URI(https://example.org/app.js)>> <</F(https://example.org/a.exe)>>"), 0);
        // A file of nothing but brackets must cost one pass, not one search per bracket.
        let t = std::time::Instant::now();
        n(&b"(".repeat(20 << 20));
        n(&b")".repeat(1 << 20));
        assert!(t.elapsed().as_secs() < 10, "{:?}", t.elapsed());
    }

    #[test]
    fn findings_need_actions_that_run_by_themselves() {
        let rules = |b: &[u8]| findings(b).into_iter().map(|f| f.rule).collect::<Vec<_>>();
        let on_open = b"%PDF-1.7\n1 0 obj <</Type/Catalog/OpenAction 2 0 R>> endobj 2 0 obj <</S/JavaScript/JS(this.exportDataObject())>> endobj";
        assert_eq!(rules(on_open), ["builtin.pdf_javascript_on_open"]);
        // A form that adds up its fields: JavaScript, but for the form.
        let form = b"%PDF-1.7\n1 0 obj <</Type/Catalog/AcroForm 3 0 R/OpenAction 2 0 R>> endobj 2 0 obj <</S/JavaScript/JS(AFSimple_Calculate)>> endobj";
        assert!(rules(form).is_empty());
        let launch = b"%PDF-1.4\n1 0 obj <</S/Launch/Win<</F(cmd.exe)/P(/c calc)>>>> endobj";
        assert_eq!(rules(launch), ["builtin.pdf_launch"]);
        let attached = b"%PDF-1.4\n1 0 obj <</Type/EmbeddedFile>> endobj 2 0 obj <</Type/Filespec/F(invoice.js)/EF<</F 1 0 R>>>> endobj";
        assert_eq!(rules(attached), ["builtin.pdf_embedded_program"]);
        let hidden = b"%PDF-1.4\n1 0 obj <</Type/Catalog/Open#41ction 2 0 R>> endobj 2 0 obj <</S/J#61vaScript/JS(x)>> endobj";
        assert_eq!(rules(hidden), ["builtin.pdf_javascript_on_open", "builtin.pdf_hidden_names"]);
        let lure = b"%PDF-1.7\n1 0 obj <</Type/Page>> endobj 2 0 obj <</S/URI/URI(...)>> endobj trailer <</Encrypt 3 0 R>>";
        assert_eq!(rules(lure), ["builtin.pdf_hidden_link_lure"]);
        let report = b"%PDF-1.7\n1 0 obj <</Type/Catalog/Pages 2 0 R>> endobj 3 0 obj <</S/URI/URI(https://example.org/report.html)>> endobj";
        assert!(rules(report).is_empty());
    }

    #[test]
    fn plain_text_and_broken_streams_are_harmless() {
        assert_eq!(keys(b"hello"), Keys::default());
        let k = keys(b"%PDF-1.4\n1 0 obj <</Type/ObjStm>>\nstream\nnot zlib at all\nendstream");
        assert_eq!(k.obj_streams, 1);
        assert_eq!(k.javascript, 0);
    }
}
