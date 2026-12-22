//! RTF documents and the objects they embed: the route of the Equation Editor exploits
//! (CVE-2017-11882, CVE-2018-0802) and of OLE2Link (CVE-2017-0199), still the most common way a
//! Word attachment runs code without macros. Word opens RTF whatever the file is called (.doc,
//! .rtf, an RTF part inside a .docx), so the scanner calls this for any file that starts like one.
//!
//! Only the embedded objects are read: `\objdata` groups are reduced to their hex digits (control
//! words and braces that obfuscators sprinkle in are dropped first, as Word drops them), decoded,
//! and searched for the class names and CLSIDs of the components those exploits need.

use crate::rules::Severity;
use crate::Finding;

/// Most bytes of objects decoded per file.
const MAX_OBJECT_BYTES: usize = 16 * 1024 * 1024;
const MAX_OBJECTS: usize = 64;

/// Equation Editor 3.0, removed by Microsoft in 2018: an embedded one exists to exploit it.
const EQUATION_CLSIDS: &[[u8; 16]] = &[
    [0x02, 0xCE, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    [0x01, 0xCE, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
];
/// OLE2Link (StdOleLink): an object that loads its content from an address when the file opens.
const OLE2LINK_CLSID: [u8; 16] = [0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46];

/// Word reads a file as RTF when it starts with `{\rt` (not the full `{\rtf1` the format asks for).
pub fn is_rtf(b: &[u8]) -> bool {
    b.starts_with(b"{\\rt")
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Objects {
    pub count: usize,
    pub equation: bool,
    pub ole2link: bool,
    /// `\objupdate`: Word refreshes the object as the file opens, without a click.
    pub auto_update: bool,
    /// A Packager object whose file name runs code (.exe, .js, .hta, ...).
    pub package_program: bool,
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// The hex digits of one `\objdata` group, decoded, with control words and nested groups' braces
/// skipped. Stops at the brace that closes the group.
fn objdata(b: &[u8], mut i: usize, budget: &mut usize) -> Vec<u8> {
    let mut depth = 1usize;
    let mut out = Vec::new();
    let mut high: Option<u8> = None;
    while i < b.len() && depth > 0 && *budget > 0 {
        match b[i] {
            // `{\*\...}` is a destination Word skips when it does not know it: skip it too, with
            // whatever digits it holds (obfuscators hide hex-looking text there).
            b'{' if b.get(i + 1..i + 3) == Some(b"\\*") => {
                let mut d = 0usize;
                while i < b.len() {
                    match b[i] {
                        b'{' => d += 1,
                        b'}' => {
                            d -= 1;
                            if d == 0 {
                                break;
                            }
                        }
                        b'\\' => i += 1,
                        _ => {}
                    }
                    i += 1;
                }
            }
            b'{' => depth += 1,
            b'}' => depth -= 1,
            b'\\' => {
                // A control word (letters, an optional number, one optional space) or a control symbol.
                i += 1;
                if i < b.len() && b[i].is_ascii_alphabetic() {
                    while i < b.len() && b[i].is_ascii_alphabetic() {
                        i += 1;
                    }
                    if i < b.len() && (b[i] == b'-' || b[i].is_ascii_digit()) {
                        i += 1;
                        while i < b.len() && b[i].is_ascii_digit() {
                            i += 1;
                        }
                    }
                    if i < b.len() && b[i] == b' ' {
                        i += 1;
                    }
                    continue;
                }
            }
            c => {
                if let Some(v) = hex_val(c) {
                    match high.take() {
                        Some(h) => {
                            out.push(h << 4 | v);
                            *budget -= 1;
                        }
                        None => high = Some(v),
                    }
                }
            }
        }
        i += 1;
    }
    out
}

fn find(hay: &[u8], needle: &[u8]) -> bool {
    memchr::memmem::find(hay, needle).is_some()
}

fn find_ci(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
}

const PROGRAM_EXT: &[&[u8]] = &[b".exe", b".scr", b".js", b".jse", b".vbs", b".vbe", b".hta", b".bat", b".cmd", b".ps1", b".lnk", b".wsf", b".cpl", b".dll", b".sct"];

pub fn objects(b: &[u8]) -> Objects {
    let mut o = Objects::default();
    if !is_rtf(b) {
        return o;
    }
    let mut budget = MAX_OBJECT_BYTES;
    let mut from = 0;
    while o.count < MAX_OBJECTS {
        let Some(p) = memchr::memmem::find(&b[from..], b"\\objdata") else { break };
        let at = from + p + 8;
        from = at;
        let data = objdata(b, at, &mut budget);
        if data.is_empty() {
            continue;
        }
        o.count += 1;
        // The OLE1 header names the class ("Equation.3", "Package", "OLE2Link"); the embedded
        // compound file carries the CLSID. Either is enough: obfuscators change one or the other.
        let head = &data[..data.len().min(256)];
        if find_ci(head, b"equation.") || find_ci(head, b"eqnedt") || EQUATION_CLSIDS.iter().any(|c| find(&data, c)) {
            o.equation = true;
        }
        if find_ci(head, b"ole2link") || find(&data, &OLE2LINK_CLSID) {
            o.ole2link = true;
        }
        if find_ci(head, b"package") {
            let lower: Vec<u8> = data[..data.len().min(4096)].to_ascii_lowercase();
            if PROGRAM_EXT.iter().any(|e| lower.windows(e.len() + 1).any(|w| w.starts_with(e) && w[e.len()] == 0)) {
                o.package_program = true;
            }
        }
        if budget == 0 {
            break;
        }
    }
    // Whole-file signs that do not need the object decoded.
    o.auto_update = find(b, b"\\objupdate");
    if !o.equation {
        o.equation = find_ci(b, b"equation.3") || find_ci(b, b"4571756174696f6e2e33") || find_ci(b, b"02ce020000000000c000000000000046");
    }
    if !o.ole2link {
        o.ole2link = find_ci(b, b"4f4c45324c696e6b") || find_ci(b, b"0003000000000000c000000000000046");
    }
    o
}

fn finding(rule: &str, severity: Severity, vi: &str, en: &str) -> Finding {
    Finding {
        rule: rule.into(),
        family: "exploit".into(),
        severity,
        message_vi: vi.into(),
        message_en: Some(en.into()),
        auto_quarantine: severity == Severity::Malware,
    }
}

/// An embedded OLE object on its own (an `oleObject*.bin` part of a .docx or .xlsx): its class
/// is the compound file's root CLSID, plus the same searches as for an RTF object.
pub fn ole_object_findings(b: &[u8]) -> Vec<Finding> {
    let root = cfb::CompoundFile::open(std::io::Cursor::new(b)).ok().map(|c| *c.root_entry().clsid().as_bytes());
    let mut o = Objects { count: 1, ..Objects::default() };
    let clsid_is = |c: &[u8; 16]| root.is_some_and(|r| uuid_bytes_le(&r) == *c);
    o.equation = EQUATION_CLSIDS.iter().any(clsid_is) || find_ci(&b[..b.len().min(1 << 20)], b"equation native");
    o.ole2link = clsid_is(&OLE2LINK_CLSID);
    from_objects(&o)
}

/// cfb gives the CLSID as a UUID (big-endian fields); the file stores the first three fields little-endian.
fn uuid_bytes_le(u: &[u8; 16]) -> [u8; 16] {
    let mut b = *u;
    b[0..4].reverse();
    b[4..6].reverse();
    b[6..8].reverse();
    b
}

pub fn findings(b: &[u8]) -> Vec<Finding> {
    from_objects(&objects(b))
}

/// URL moniker {79EAC9E0-BAF9-11CE-8C82-00AA004BA90B} as stored: a link that loads from the web.
const URL_MONIKER: [u8; 16] = [0xE0, 0xC9, 0xEA, 0x79, 0xF9, 0xBA, 0xCE, 0x11, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B];

/// Objects embedded in an Office 97-2003 file (.xls, .doc, .ppt, and an .xlsx that is really one):
/// each sits in its own storage with a `\x01Ole` stream, which for a linked object holds the
/// moniker it loads from. A web address there is CVE-2017-0199 in a spreadsheet: the 22/12
/// measurement found it in nearly every missed .xls. Equation Editor objects are found by CLSID.
pub fn ole_document_findings(b: &[u8]) -> Vec<Finding> {
    use std::io::Read;
    let Ok(mut comp) = cfb::CompoundFile::open(std::io::Cursor::new(b)) else { return Vec::new() };
    let mut o = Objects::default();
    let mut web_text = false;
    let entries: Vec<(std::path::PathBuf, bool, [u8; 16])> =
        comp.walk().take(4096).map(|e| (e.path().to_path_buf(), e.is_stream(), uuid_bytes_le(e.clsid().as_bytes()))).collect();
    for (path, is_stream, clsid) in &entries {
        if !is_stream {
            if EQUATION_CLSIDS.contains(clsid) {
                o.equation = true;
            }
            if *clsid == OLE2LINK_CLSID {
                o.ole2link = true;
            }
            continue;
        }
        let name = path.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
        if name != "\u{1}ole" {
            continue;
        }
        o.count += 1;
        let mut head = Vec::new();
        if let Ok(s) = comp.open_stream(path) {
            let _ = s.take(64 * 1024).read_to_end(&mut head);
        }
        if find(&head, &URL_MONIKER) {
            o.ole2link = true;
        }
        let utf16_http: Vec<u8> = "http".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        if find(&head, &utf16_http) || find_ci(&head, b"http://") || find_ci(&head, b"https://") {
            web_text = true;
        }
    }
    let mut out = from_objects(&o);
    if web_text && !o.ole2link {
        out.push(finding(
            "builtin.ole_object_web_link",
            Severity::Suspicious,
            "Tài liệu có đối tượng nhúng trỏ tới một địa chỉ web: khi mở, Office có thể tải nội dung từ đó.",
            "The document has an embedded object pointing at a web address: Office may load content from it on open.",
        ));
    }
    out
}

fn from_objects(o: &Objects) -> Vec<Finding> {
    let mut out = Vec::new();
    if o.equation {
        out.push(finding(
            "builtin.rtf_equation_editor",
            Severity::Malware,
            "Tài liệu nhúng Equation Editor, thành phần Microsoft đã gỡ năm 2018 vì lỗi bảo mật: chỉ mã độc còn dùng.",
            "The document embeds Equation Editor, which Microsoft removed in 2018 for its security holes: only malware still uses it.",
        ));
    }
    if o.ole2link && (o.auto_update || o.count > 0) {
        out.push(finding(
            "builtin.rtf_ole2link",
            Severity::Malware,
            "Tài liệu tự tải nội dung từ Internet khi mở (OLE2Link): cách mã độc chạy mà không cần macro.",
            "The document fetches content from the internet as it opens (OLE2Link): a way malware runs without macros.",
        ));
    }
    if o.package_program {
        out.push(finding(
            "builtin.rtf_embedded_program",
            Severity::Suspicious,
            "Tài liệu có gói kèm một chương trình hoặc script: đừng bấm vào biểu tượng trong tài liệu.",
            "The document carries a program or script inside: do not click the icon in it.",
        ));
    }
    if out.is_empty() && o.auto_update && o.count > 0 {
        out.push(finding(
            "builtin.rtf_object_autoupdate",
            Severity::Suspicious,
            "Tài liệu có đối tượng nhúng tự chạy khi mở: tài liệu bình thường hiếm khi cần.",
            "The document has an embedded object that refreshes itself as the file opens: ordinary documents rarely need it.",
        ));
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// An RTF with one embedded object of class `class` whose data holds `payload`.
    pub fn rtf_with(class: &str, payload: &[u8], extra: &str) -> Vec<u8> {
        let mut ole1 = vec![0x01, 0x05, 0, 0, 0x02, 0, 0, 0];
        ole1.extend_from_slice(&((class.len() + 1) as u32).to_le_bytes());
        ole1.extend_from_slice(class.as_bytes());
        ole1.push(0);
        ole1.extend_from_slice(&[0; 8]);
        ole1.extend_from_slice(payload);
        format!("{{\\rtf1\\ansi{{\\object\\objemb{extra}{{\\*\\objclass x}}{{\\*\\objdata {}}}}}}}", hex(&ole1)).into_bytes()
    }

    #[test]
    fn equation_editor_by_class_by_clsid_and_through_junk() {
        assert!(objects(&rtf_with("Equation.3", b"\x1c\x00", "")).equation);
        let mut storage = vec![0xD0, 0xCF, 0x11, 0xE0];
        storage.extend_from_slice(&EQUATION_CLSIDS[0]);
        assert!(objects(&rtf_with("Word.Document.8", &storage, "")).equation);
        // Control words and groups inside the hex, as obfuscators write them.
        let mut s = String::from_utf8(rtf_with("Equation.3", b"", "")).unwrap();
        let at = s.find("\\objdata ").unwrap() + 9;
        s.insert_str(at + 6, "{\\*\\junk 12}\\par ");
        s.insert_str(at + 2, "\\bin0 ");
        let f = findings(s.as_bytes());
        assert_eq!(f[0].rule, "builtin.rtf_equation_editor");
        assert_eq!(f[0].severity, Severity::Malware);
    }

    #[test]
    fn ole2link_with_auto_update_and_packaged_programs() {
        let mut link = Vec::new();
        link.extend_from_slice(&OLE2LINK_CLSID);
        let f = findings(&rtf_with("Word.Document.8", &link, "\\objupdate"));
        assert!(f.iter().any(|f| f.rule == "builtin.rtf_ole2link"));
        let pkg = findings(&rtf_with("Package", b"\x02\x00invoice.pdf.exe\x00C:\\x\\invoice.pdf.exe\x00", ""));
        assert_eq!(pkg.iter().map(|f| f.rule.as_str()).collect::<Vec<_>>(), ["builtin.rtf_embedded_program"]);
    }

    #[test]
    fn embedded_ole_objects_by_root_clsid() {
        use std::io::Cursor;
        let object = |clsid: [u8; 16]| {
            let mut c = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
            c.set_storage_clsid("/", uuid::Uuid::from_bytes_le(clsid)).unwrap();
            c.create_stream("/\u{1}Ole10Native").unwrap();
            c.flush().unwrap();
            c.into_inner().into_inner()
        };
        let eq = ole_object_findings(&object(EQUATION_CLSIDS[0]));
        assert_eq!(eq.iter().map(|f| f.rule.as_str()).collect::<Vec<_>>(), ["builtin.rtf_equation_editor"]);
        assert!(ole_object_findings(&object([7; 16])).is_empty());
        // Inside a .docx, as word/embeddings/oleObject1.bin, through the whole scan.
        let docx = crate::extract::tests::zip_of(&[
            ("[Content_Types].xml", br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>"#),
            ("word/embeddings/oleObject1.bin", &object(EQUATION_CLSIDS[1])),
        ]);
        let r = crate::scan_named("hop-dong.docx", &docx, None, None);
        assert!(r.findings.iter().any(|f| f.rule == "builtin.rtf_equation_editor"), "{:?}", r.findings);
    }

    #[test]
    fn spreadsheet_objects_that_link_to_the_web() {
        use std::io::{Cursor, Write};
        let xls = |ole: &[u8]| {
            let mut c = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
            c.create_stream("/Workbook").unwrap().write_all(&[9, 8, 0, 0]).unwrap();
            c.create_storage("/MBD0001FE6D").unwrap();
            c.create_stream("/MBD0001FE6D/\u{1}Ole").unwrap().write_all(ole).unwrap();
            c.flush().unwrap();
            c.into_inner().into_inner()
        };
        let mut linked = vec![1, 0, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        linked.extend_from_slice(&URL_MONIKER);
        linked.extend("http://198.51.100.7/x.doc".encode_utf16().flat_map(|u| u.to_le_bytes()));
        let f = ole_document_findings(&xls(&linked));
        assert_eq!(f.iter().map(|f| f.rule.as_str()).collect::<Vec<_>>(), ["builtin.rtf_ole2link"]);
        let r = crate::scan_named("bang-luong.xls", &xls(&linked), None, None);
        assert_eq!(r.verdict, Some(Severity::Malware));
        // An ordinary embedded chart: an \x01Ole stream with flags only.
        assert!(ole_document_findings(&xls(&[1, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])).is_empty());
    }

    #[test]
    fn rtf_altchunk_inside_a_docx() {
        let docx = crate::extract::tests::zip_of(&[
            ("[Content_Types].xml", br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>"#),
            ("word/afchunk.rtf", &rtf_with("Equation.3", b"", "")),
        ]);
        let r = crate::scan_named("bao-gia.docx", &docx, None, None);
        assert_eq!(r.verdict, Some(Severity::Malware));
    }

    #[test]
    fn ordinary_rtf_with_pictures_and_objects_is_clean() {
        let plain = b"{\\rtf1\\ansi\\deff0 {\\fonttbl{\\f0 Times;}} Hello {\\pict\\pngblip 89504e470d0a1a0a}}";
        assert!(findings(plain).is_empty());
        let chart = rtf_with("Excel.Chart.8", &[0xD0, 0xCF, 0x11, 0xE0, 1, 2, 3], "");
        assert!(findings(&chart).is_empty());
        assert!(!is_rtf(b"%PDF"));
    }
}
