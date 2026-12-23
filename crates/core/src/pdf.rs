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
    /// `/Win` launch parameters: a program and its command line.
    pub launch_win: u32,
    /// `/JS` strings that only print the page (`this.print(true);`), as invoice and ticket systems write.
    pub js_print: u32,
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
    /// Web links whose address is a program, or names a computer by number instead of a site.
    pub program_links: u32,
    pub ip_links: u32,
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
            if only_prints(&b[end..]) {
                k.js_print += 1;
            }
        } else if hit(b"OpenAction") {
            k.open_action += 1;
        } else if hit(b"AA") {
            k.additional_actions += 1;
        } else if hit(b"Launch") {
            k.launch += 1;
        } else if hit(b"Win") {
            k.launch_win += 1;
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

/// The string after `/JS` is a single call to `print` and nothing else.
fn only_prints(after: &[u8]) -> bool {
    let s = &after[..after.len().min(128)].trim_ascii_start();
    let Some(s) = s.strip_prefix(b"(") else { return false };
    let mut depth = 1;
    let mut code = Vec::new();
    for &c in s {
        match c {
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            break;
        }
        if c != b'\\' && !c.is_ascii_whitespace() {
            code.push(c.to_ascii_lowercase());
        }
    }
    let code = code.strip_prefix(b"this.").unwrap_or(&code);
    let Some(args) = code.strip_prefix(b"print(").map(|a| a.strip_suffix(b";").unwrap_or(a)).and_then(|a| a.strip_suffix(b")")) else { return false };
    // Printer settings only: words, quotes, commas, the braces and colons of `{bUI: true}`.
    depth == 0 && args.iter().all(|c| c.is_ascii_alphanumeric() || b"'\"{}:,.".contains(c))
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

/// Web addresses in `/URI (...)` strings: how many go straight to a program, how many to a bare IP
/// address. A visible link to a download page is neither.
fn links(b: &[u8], k: &mut Keys) {
    for at in memchr::memmem::find_iter(b, b"/URI").take(4096) {
        let Some(s) = b[at + 4..b.len().min(at + 2052)].trim_ascii_start().strip_prefix(b"(") else { continue };
        let end = s.iter().position(|&c| c == b')').unwrap_or(s.len());
        let url = String::from_utf8_lossy(&s[..end]).to_ascii_lowercase();
        let Some(rest) = url.trim().strip_prefix("http://").or_else(|| url.trim().strip_prefix("https://")) else { continue };
        let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
        let host = host.split(':').next().unwrap_or(host);
        let path = path.split(['?', '#']).next().unwrap_or(path);
        if PROGRAM_EXT.iter().any(|e| path.ends_with(e)) {
            k.program_links += 1;
        }
        let local = ["10.", "192.168.", "127.", "172."].iter().any(|p| host.starts_with(p));
        if !local && host.split('.').count() == 4 && host.split('.').all(|p| p.parse::<u8>().is_ok()) {
            k.ip_links += 1;
        }
    }
}

/// Inflated bodies of `/Type /ObjStm` streams (Flate only), within the budget.
fn object_streams(b: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut budget = INFLATE_BUDGET.min(usize::try_from(crate::extract::shared_left()).unwrap_or(usize::MAX));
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
            crate::extract::shared_charge(v.len() as u64);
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
    links(b, &mut k);
    for s in object_streams(b) {
        count_names(&s, &mut k);
        k.program_targets += program_targets(&s);
        links(&s, &mut k);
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
    let scripted = k.js > k.js_print || (k.js == 0 && k.javascript > 0);
    let mut out = Vec::new();
    // Word and LaTeX write a link to another document as Launch too: it must name a program.
    if k.launch > 0 && k.program_targets + k.launch_win > 0 {
        out.push(finding(
            "builtin.pdf_launch",
            "Tệp PDF có lệnh chạy một chương trình trên máy (Launch): tài liệu bình thường không làm vậy.",
            "The PDF asks the reader to run a program (Launch): ordinary documents do not.",
        ));
    }
    if scripted && k.open_action + k.additional_actions > 0 && k.acroform == 0 {
        out.push(finding(
            "builtin.pdf_javascript_on_open",
            "Tệp PDF chạy JavaScript ngay khi mở mà không có biểu mẫu nào cần đến: dấu hiệu tài liệu độc hại.",
            "The PDF runs JavaScript as it opens, with no form that would need it: a sign of a malicious document.",
        ));
    }
    // A page or two that exist to be clicked: the "invoice" or "secure document" with one button.
    // Manuals link to installers too, among many pages and many other links.
    if k.program_links + k.ip_links > 0 && (1..=3).contains(&k.pages) && k.uri <= 12 {
        out.push(finding(
            "builtin.pdf_program_link",
            "Tệp PDF ngắn có nút hoặc đường dẫn tải thẳng một chương trình (hoặc trỏ tới một máy lạ không có tên miền): đừng bấm vào.",
            "A short PDF has a button or link that downloads a program directly (or points at a computer with no site name): do not click it.",
        ));
    }
    if k.embedded_file > 0 && k.program_targets > 0 {
        out.push(finding(
            "builtin.pdf_embedded_program",
            "Tệp PDF đính kèm một chương trình hoặc script: đừng mở tệp đính kèm.",
            "The PDF carries a program or script as an attachment: do not open the attachment.",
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
    fn short_documents_that_link_to_a_program() {
        let doc = |pages: usize, url: &str| {
            let mut d = b"%PDF-1.7\n".to_vec();
            d.extend(b"1 0 obj <</Type /Page>> endobj\n".repeat(pages));
            d.extend(format!("9 0 obj <</Type/Annot/A <</S /URI /URI ({url})>>>> endobj").as_bytes());
            findings(&d).into_iter().map(|f| f.rule).collect::<Vec<_>>()
        };
        for bad in ["https://files.example/Adobe_Update.msi", "http://203.0.113.9/view", "https://a.example/x.exe?id=1"] {
            assert_eq!(doc(1, bad), ["builtin.pdf_program_link"], "{bad}");
        }
        for ok in ["https://example.com/download", "http://192.168.1.10/bao-cao", "https://example.com/a.js.html", "mailto:a@example.com"] {
            assert!(doc(1, ok).is_empty(), "{ok}");
        }
        // A manual.
        assert!(doc(40, "https://files.example/setup.exe").is_empty());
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
        // An invoice that opens the print window, a manual that links to a file beside it, and a
        // locked one-page bank statement with a link: all ordinary.
        for ok in [
            &b"%PDF-1.4\n1 0 obj <</Type/Catalog/OpenAction 2 0 R/Names<</JavaScript 3 0 R>>>> endobj 2 0 obj <</S/JavaScript/JS (this.print\\({bUI: true}\\);)>> endobj"[..],
            b"%PDF-1.5\n1 0 obj <</S/Launch/F(phu-luc.docx)>> endobj",
            b"%PDF-1.7\n1 0 obj <</Type/Page>> endobj 2 0 obj <</S/URI/URI(...)>> endobj trailer <</Encrypt 3 0 R>>",
        ] {
            assert!(rules(ok).is_empty(), "{}", String::from_utf8_lossy(ok));
        }
        let more = b"%PDF-1.4\n1 0 obj <</OpenAction<</S/JavaScript/JS(print();app.launchURL(x))>>>> endobj";
        assert_eq!(rules(more), ["builtin.pdf_javascript_on_open"]);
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
