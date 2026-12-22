//! RTF documents and the objects they embed: the route of the Equation Editor exploits
//! (CVE-2017-11882, CVE-2018-0802) and of OLE2Link (CVE-2017-0199), still the most common way a
//! Word attachment runs code without macros. Word opens RTF whatever the file is called (.doc,
//! .rtf, an RTF part inside a .docx), so the scanner calls this for any file that starts like one.
//!
//! Only the embedded objects are read: `\objdata` groups are reduced to their hex digits (control
//! words and braces that obfuscators sprinkle in are dropped first, as Word drops them), decoded,
//! and searched for the class names and CLSIDs of the components those exploits need.
//!
//! Neither component is malware by itself. Reports, exam papers and theses written before 2018 are
//! full of real Equation Editor objects, and a spreadsheet pasted as a link is an OLE2Link object.
//! So an equation counts only when it is not a well-formed equation, and a link only when it loads
//! from the web. All findings are "suspicious" (heur.rs says why): nothing is moved on these alone.

use crate::rules::Severity;
use crate::Finding;

/// Most bytes of objects decoded per file.
const MAX_OBJECT_BYTES: usize = 16 * 1024 * 1024;
const MAX_OBJECTS: usize = 64;

/// Most bytes walked while decoding, beyond the file's own size: `\\objdata` groups can nest, and
/// each is read from its own start.
const EXTRA_WORK: usize = 64 * 1024 * 1024;
const OLE_MAGIC: &[u8] = &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

/// Equation Editor 3.0, removed by Microsoft in 2018 (CVE-2017-11882). MathType's class (0002CE03)
/// is not here: it is a different program that never had the hole.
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
    /// An Equation Editor object that is not a well-formed equation (see [`real_equation`]).
    pub equation: bool,
    /// Well-formed equations: ordinary documents have them.
    pub equations_ok: usize,
    /// A linked object that loads from a web address.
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
/// skipped. Stops at the brace that closes the group; also returns where it stopped.
fn objdata(b: &[u8], mut i: usize, budget: &mut usize) -> (Vec<u8>, usize) {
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
    (out, i.min(b.len()))
}

fn find(hay: &[u8], needle: &[u8]) -> bool {
    memchr::memmem::find(hay, needle).is_some()
}

fn find_ci(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
}

const PROGRAM_EXT: &[&[u8]] = &[b".exe", b".scr", b".js", b".jse", b".vbs", b".vbe", b".hta", b".bat", b".cmd", b".ps1", b".lnk", b".wsf", b".cpl", b".dll", b".sct"];

/// A real equation, as Equation Editor wrote it: the 28-byte header, MTEF 1 to 3, a plausible size,
/// and no font record whose name is longer than the 32 characters Windows allows (the overflow of
/// CVE-2017-11882 and CVE-2018-0802). A real one has zero bytes all over, so a long run without any
/// where a name would be is the sign; the records are not walked one by one.
fn real_equation(native: &[u8]) -> bool {
    let Some((head, mtef)) = native.split_at_checked(28) else { return false };
    let size = u32::from_le_bytes([head[8], head[9], head[10], head[11]]) as usize;
    if head[..2] != [28, 0] || head[2..6] != [0, 0, 2, 0] || size > mtef.len() || size > 16 * 1024 {
        return false;
    }
    if mtef.len() < 5 || !(1..=3).contains(&mtef[0]) || mtef[1] > 1 || mtef[2] > 1 {
        return false;
    }
    // A font record is the tag 8, the typeface, the style, then the name up to a zero byte.
    let long = |at: usize| mtef.get(at..at + 33).is_some_and(|n| !n.contains(&0));
    !(5..mtef.len()).any(|i| mtef[i] == 8 && long(i + 3))
}

/// The address a linked object loads from is on the web: a URL moniker, or the address itself.
fn from_the_web(b: &[u8]) -> bool {
    find(b, &URL_MONIKER) || find(b, b"h\0t\0t\0p\0") || find_ci(b, b"http://") || find_ci(b, b"https://")
}

/// Objects in a compound file: one object on its own (an `oleObject1.bin` part, or an RTF object's
/// data) or an Office 97-2003 document, where each sits in its own storage. A link's address is in
/// the `\x01Ole` stream; an equation's content in `Equation Native`. `None` when it cannot be read.
fn ole_objects(b: &[u8]) -> Option<Objects> {
    use std::io::Read;
    let mut comp = cfb::CompoundFile::open(std::io::Cursor::new(b)).ok()?;
    let mut o = Objects::default();
    let mut equations = Vec::new();
    let mut links = Vec::new();
    for e in comp.walk().take(4096) {
        let path = e.path().to_path_buf();
        if !e.is_stream() {
            if EQUATION_CLSIDS.contains(&uuid_bytes_le(e.clsid().as_bytes())) {
                equations.push(path);
            }
        } else if e.name().eq_ignore_ascii_case("\u{1}ole") {
            links.push(path);
        }
    }
    let mut read = |path: &std::path::Path| {
        let mut v = Vec::new();
        if let Ok(s) = comp.open_stream(path) {
            let _ = s.take(64 * 1024).read_to_end(&mut v);
        }
        v
    };
    o.count = equations.len() + links.len();
    for storage in equations {
        if real_equation(&read(&storage.join("Equation Native"))) {
            o.equations_ok += 1;
        } else {
            o.equation = true;
        }
    }
    o.ole2link = links.iter().any(|p| from_the_web(&read(p)));
    Some(o)
}

pub fn objects(b: &[u8]) -> Objects {
    let mut o = Objects::default();
    if !is_rtf(b) {
        return o;
    }
    // Word refreshes such an object as the file opens, without a click.
    o.auto_update = find(b, b"\\objupdate");
    let mut budget = MAX_OBJECT_BYTES;
    let mut work = b.len().saturating_add(EXTRA_WORK);
    let mut from = 0;
    while o.count < MAX_OBJECTS && budget > 0 && work > 0 {
        let Some(p) = memchr::memmem::find(&b[from..], b"\\objdata") else { break };
        let at = from + p + 8;
        from = at;
        let (data, stop) = objdata(&b[..at.saturating_add(work).min(b.len())], at, &mut budget);
        work = work.saturating_sub((stop - at).max(1));
        if data.is_empty() {
            continue;
        }
        o.count += 1;
        // The OLE1 header names the class ("Equation.3", "Package", "OLE2Link"); the embedded
        // compound file carries the CLSID. Either is enough: obfuscators change one or the other.
        let head = &data[..data.len().min(256)];
        let inner = memchr::memmem::find(&data, OLE_MAGIC).and_then(|at| ole_objects(&data[at..])).unwrap_or_default();
        let equation = find_ci(head, b"equation.3") || find_ci(head, b"equation.2") || find_ci(head, b"eqnedt") || EQUATION_CLSIDS.iter().any(|c| find(&data, c));
        if equation {
            // Word never marks a real equation for refresh on open; exploits do, to need no click.
            if inner.equations_ok > 0 && !inner.equation && !o.auto_update {
                o.equations_ok += 1;
            } else {
                o.equation = true;
            }
        }
        if inner.ole2link || ((find_ci(head, b"ole2link") || find(&data, &OLE2LINK_CLSID)) && from_the_web(&data)) {
            o.ole2link = true;
        }
        if find_ci(head, b"package") {
            let lower: Vec<u8> = data[..data.len().min(4096)].to_ascii_lowercase();
            if PROGRAM_EXT.iter().any(|e| lower.windows(e.len() + 1).any(|w| w.starts_with(e) && w[e.len()] == 0)) {
                o.package_program = true;
            }
        }
    }
    // Objects the decoder could not follow: the names in clear or in hex, when nothing above
    // explains them.
    if !o.equation && o.equations_ok == 0 {
        o.equation = find_ci(b, b"\\objclass equation.3") || find_ci(b, b"4571756174696f6e2e33") || find_ci(b, b"02ce020000000000c000000000000046");
    }
    if !o.ole2link {
        o.ole2link = (find_ci(b, b"4f4c45324c696e6b") || find_ci(b, b"0003000000000000c000000000000046")) && find_ci(b, b"e0c9ea79f9bace118c8200aa004ba90b");
    }
    o
}

fn finding(rule: &str, vi: &str, en: &str) -> Finding {
    Finding {
        rule: rule.into(),
        family: "exploit".into(),
        severity: Severity::Suspicious,
        message_vi: vi.into(),
        message_en: Some(en.into()),
        auto_quarantine: false,
    }
}

/// Objects of an OLE2 file: an Office 97-2003 document (.xls, .doc, .ppt, and an .xlsx that is
/// really one), or an embedded object on its own (an `oleObject*.bin` part of a .docx or .xlsx).
pub fn ole_findings(b: &[u8]) -> Vec<Finding> {
    ole_objects(b).map(|o| from_objects(&o)).unwrap_or_default()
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

fn from_objects(o: &Objects) -> Vec<Finding> {
    let mut out = Vec::new();
    if o.equation {
        out.push(finding(
            "builtin.rtf_equation_editor",
            "Tài liệu có đối tượng Equation Editor nhưng bên trong không phải công thức: cách mã độc lợi dụng lỗi cũ của Word để chạy.",
            "The document has an Equation Editor object that holds no real equation: how malware uses an old hole in Word to run.",
        ));
    }
    if o.ole2link {
        out.push(finding(
            "builtin.rtf_ole2link",
            "Tài liệu có đối tượng tự tải nội dung từ một địa chỉ web khi mở (OLE2Link): mã độc hay dùng cách này để chạy mà không cần macro.",
            "The document has an object that loads its content from a web address as it opens (OLE2Link): a way malware runs without macros.",
        ));
    }
    if o.package_program {
        out.push(finding(
            "builtin.rtf_embedded_program",
            "Tài liệu có gói kèm một chương trình hoặc script: đừng bấm vào biểu tượng trong tài liệu.",
            "The document carries a program or script inside: do not click the icon in it.",
        ));
    }
    if out.is_empty() && o.auto_update && o.count > 0 {
        out.push(finding(
            "builtin.rtf_object_autoupdate",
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
        assert!(f[0].severity == Severity::Suspicious && !f[0].auto_quarantine);
    }

    /// An equation as Equation Editor stores it: header, MTEF 3, `x = 1` with a named font.
    fn native(font: &[u8]) -> Vec<u8> {
        let mut mtef = vec![3, 1, 1, 3, 10, 10, 1, 8, 2, 0];
        mtef.extend_from_slice(font);
        mtef.extend_from_slice(&[0, 2, 0x83, b'x', 0, 2, 0x86, b'=', 0, 2, 0x88, b'1', 0, 0, 0]);
        let mut v = vec![28, 0, 0, 0, 2, 0, 0, 0];
        v.extend_from_slice(&(mtef.len() as u32).to_le_bytes());
        v.resize(28, 0);
        v.extend_from_slice(&mtef);
        v
    }

    fn object(clsid: [u8; 16], stream: &str, content: &[u8]) -> Vec<u8> {
        use std::io::{Cursor, Write};
        let mut c = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
        c.set_storage_clsid("/", uuid::Uuid::from_bytes_le(clsid)).unwrap();
        c.create_stream(format!("/{stream}")).unwrap().write_all(content).unwrap();
        c.flush().unwrap();
        c.into_inner().into_inner()
    }

    /// An embedded, ordinary equation (also a fuzz seed).
    pub fn equation_object() -> Vec<u8> {
        object(EQUATION_CLSIDS[0], "Equation Native", &native(b"Times New Roman"))
    }

    #[test]
    fn real_equations_are_ordinary_documents() {
        let good = equation_object();
        assert!(findings(&rtf_with("Equation.3", &good, "")).is_empty(), "a paper with a formula");
        assert!(ole_findings(&good).is_empty());
        // The overflow: a font name far longer than Windows allows, even in a well-formed file.
        let bad = object(EQUATION_CLSIDS[0], "Equation Native", &native(&[0x41; 48]));
        assert_eq!(findings(&rtf_with("Equation.3", &bad, ""))[0].rule, "builtin.rtf_equation_editor");
        assert_eq!(ole_findings(&bad)[0].rule, "builtin.rtf_equation_editor");
        // A real equation Word would refresh by itself is not how Word writes one.
        assert!(!findings(&rtf_with("Equation.3", &good, "\\objupdate")).is_empty());
        // MathType is another program.
        let mathtype = object([0x03, 0xCE, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46], "Equation Native", &native(b"Times"));
        assert!(findings(&rtf_with("Equation.DSMT4", &mathtype, "")).is_empty());
        // Text that only names the program.
        assert!(findings(b"{\\rtf1 See Equation.3 below {\\object{\\*\\objclass Excel.Chart.8}{\\*\\objdata 0105}}}").is_empty());
    }

    #[test]
    fn links_to_files_are_ordinary_links_to_the_web_are_not() {
        let link = |target: &str| {
            let mut v = vec![1, 0, 0, 2, 1, 0, 0, 0];
            v.extend(target.encode_utf16().flat_map(|u| u.to_le_bytes()));
            object(OLE2LINK_CLSID, "\u{1}Ole", &v)
        };
        // A range of a spreadsheet pasted as a link, on this computer and on the office's server.
        for ok in ["C:\\Bao cao\\doanh thu.xlsx", "\\\\server\\ke toan\\2026.xlsx"] {
            assert!(findings(&rtf_with("Excel.Sheet.12", &link(ok), "")).is_empty(), "{ok}");
            assert!(ole_findings(&link(ok)).is_empty(), "{ok}");
        }
        assert_eq!(findings(&rtf_with("Word.Document.8", &link("http://198.51.100.7/a.hta"), ""))[0].rule, "builtin.rtf_ole2link");
    }

    #[test]
    fn nested_objdata_costs_a_bounded_amount() {
        let mut b = b"{\\rtf1".to_vec();
        b.extend_from_slice(&b"\\objdata".repeat(1 << 20));
        let t = std::time::Instant::now();
        assert!(findings(&b).is_empty());
        assert!(t.elapsed().as_secs() < 20, "{:?}", t.elapsed());
    }

    #[test]
    fn ole2link_with_auto_update_and_packaged_programs() {
        let mut link = Vec::new();
        link.extend_from_slice(&OLE2LINK_CLSID);
        link.extend_from_slice(&URL_MONIKER);
        let f = findings(&rtf_with("Word.Document.8", &link, "\\objupdate"));
        assert!(f.iter().any(|f| f.rule == "builtin.rtf_ole2link"));
        let pkg = findings(&rtf_with("Package", b"\x02\x00invoice.pdf.exe\x00C:\\x\\invoice.pdf.exe\x00", ""));
        assert_eq!(pkg.iter().map(|f| f.rule.as_str()).collect::<Vec<_>>(), ["builtin.rtf_embedded_program"]);
    }

    #[test]
    fn embedded_ole_objects_by_root_clsid() {
        let bad = |clsid| object(clsid, "\u{1}Ole10Native", b"\x02\x00not an equation");
        let eq = ole_findings(&bad(EQUATION_CLSIDS[0]));
        assert_eq!(eq.iter().map(|f| f.rule.as_str()).collect::<Vec<_>>(), ["builtin.rtf_equation_editor"]);
        assert!(ole_findings(&bad([7; 16])).is_empty());
        // Inside a .docx, as word/embeddings/oleObject1.bin, through the whole scan.
        let docx = crate::extract::tests::zip_of(&[
            ("[Content_Types].xml", br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>"#),
            ("word/embeddings/oleObject1.bin", &bad(EQUATION_CLSIDS[1])),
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
        let f = ole_findings(&xls(&linked));
        assert_eq!(f.iter().map(|f| f.rule.as_str()).collect::<Vec<_>>(), ["builtin.rtf_ole2link"]);
        let r = crate::scan_named("bang-luong.xls", &xls(&linked), None, None);
        assert_eq!(r.verdict, Some(Severity::Suspicious));
        // An ordinary embedded chart: an \x01Ole stream with flags only.
        assert!(ole_findings(&xls(&[1, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])).is_empty());
    }

    #[test]
    fn rtf_altchunk_inside_a_docx() {
        let docx = crate::extract::tests::zip_of(&[
            ("[Content_Types].xml", br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>"#),
            ("word/afchunk.rtf", &rtf_with("Equation.3", b"", "")),
        ]);
        let r = crate::scan_named("bao-gia.docx", &docx, None, None);
        assert_eq!(r.verdict, Some(Severity::Suspicious));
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
