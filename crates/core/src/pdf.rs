//! PDF: which actions and objects a document declares, counted the way pdfid does (names with
//! `#xx` escapes decoded, so `/J#61vaScript` still counts as `/JavaScript`). A PDF reader runs
//! JavaScript, opens links, launches programs and drops attachments only through these names.
//! Compressed object streams are opened too (Flate only, size-capped): modern PDFs keep most
//! dictionaries there, and malware hides its actions there on purpose.

use serde::Serialize;
use std::io::Read;

/// Most bytes of decompressed object streams read per file.
const INFLATE_BUDGET: usize = 32 * 1024 * 1024;
const MAX_OBJSTM: usize = 256;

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
    /// Distinct program-like targets named in /F, /URI or /Launch strings (.exe, .js, .hta, ...).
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
                if raw[j] == b'#' {
                    if let Some(h) = raw.get(j + 1..j + 3).and_then(|h| std::str::from_utf8(h).ok()).and_then(|h| u8::from_str_radix(h, 16).ok()) {
                        v.push(h);
                        j += 3;
                        continue;
                    }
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

fn program_targets(b: &[u8]) -> u32 {
    let text: String = b.iter().map(|&c| (c as char).to_ascii_lowercase()).collect();
    let mut found = std::collections::HashSet::new();
    for (i, _) in text.match_indices('(') {
        let s: String = text[i + 1..].chars().take(300).take_while(|&c| c != ')').collect();
        if PROGRAM_EXT.iter().any(|e| s.trim_end().ends_with(e)) {
            found.insert(s);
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
    while out.len() < MAX_OBJSTM {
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
    fn plain_text_and_broken_streams_are_harmless() {
        assert_eq!(keys(b"hello"), Keys::default());
        let k = keys(b"%PDF-1.4\n1 0 obj <</Type/ObjStm>>\nstream\nnot zlib at all\nendstream");
        assert_eq!(k.obj_streams, 1);
        assert_eq!(k.javascript, 0);
    }
}
