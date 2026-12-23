//! Structural facts about one file, for rule work on samples that only ever exist on a CI runner
//! (docs/roadmap.md, "Detection stream": malware stays on GitHub runners). The detection report
//! keeps these per missed sample, so a heuristic can be designed from what misses look like
//! without the files leaving the runner. Facts are shapes and flags, never content: no strings,
//! no code, no names from inside a document beyond archive entry names.

use crate::{cabinet, extract, heur, iso, msi, pdf, pe, rar, sevenz, tar};
use serde::Serialize;
use sha2::{Digest, Sha256};

/// Words whose presence (yes/no, never where or how often in the text) says what a script does.
const SCRIPT_TOKENS: &[&str] = &[
    "activexobject",
    "wscript.shell",
    "shell.application",
    "createobject",
    "getobject",
    "msxml2.xmlhttp",
    "winhttp",
    "adodb.stream",
    "scripting.filesystemobject",
    "eval(",
    "execute(",
    "executeglobal",
    "eth_call",
    ":~",
    "fromcharcode",
    "string.fromcharcode",
    "chrw(",
    "chr(",
    "unescape(",
    "atob(",
    "frombase64string",
    "invoke-expression",
    "iex",
    "downloadstring",
    "downloadfile",
    "invoke-webrequest",
    "start-bitstransfer",
    "net.webclient",
    "-encodedcommand",
    "-enc ",
    "-windowstyle hidden",
    "-w hidden",
    "bypass",
    "add-mppreference",
    "reflection.assembly",
    "virtualalloc",
    "powershell",
    "cmd /c",
    "cmd.exe",
    "mshta",
    "rundll32",
    "regsvr32",
    "bitsadmin",
    "certutil",
    "curl ",
    "schtasks",
    "startup",
    "currentversion\\run",
    "http://",
    "https://",
    "\\\\",
];

#[derive(Debug, Serialize)]
pub struct ZipName {
    pub name: String,
    pub size: u64,
    pub encrypted: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub hidden: bool,
}

fn base(path: &str) -> String {
    path.rsplit('/').next().unwrap_or(path).to_string()
}

#[derive(Debug, Serialize)]
pub struct Text {
    pub lines: usize,
    pub longest_line: usize,
    /// Share of characters that are letters or digits, 0 to 1.
    pub alnum: f32,
    /// Longest run without spaces, quotes or separators (encoded payloads make long ones).
    pub longest_token: usize,
    pub tokens: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct Facts {
    pub sha256: String,
    pub size: u64,
    pub ext: String,
    /// What the first bytes say: ole, zip, pe, pdf, rar, 7z, iso, gzip, cab, lnk, text, other.
    pub magic: &'static str,
    pub entropy: f32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pe: Option<pe::Pe>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub zip: Vec<ZipName>,
    /// RAR entries (names and sizes from the headers), at most 50.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rar: Vec<ZipName>,
    /// 7z, cabinet and tar entries, at most 50.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub archive: Vec<ZipName>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<Text>,
    /// Windows installer: what kinds of actions it runs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub msi: Option<msi::Shape>,
    /// OLE2 storage and stream paths (Office 97-2003 files, MSI, encrypted OOXML), at most 60.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ole: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pdf: Option<pdf::Keys>,
    /// VBA: size, and which telling words appear.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vba: Option<VbaFacts>,
    /// Disk image entries: path, size, hidden.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub iso: Vec<(String, u64, bool)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lnk: Option<LnkFacts>,
}

#[derive(Debug, Serialize)]
pub struct VbaFacts {
    pub modules: usize,
    pub bytes: usize,
    pub unreadable: bool,
    pub auto_exec: Vec<&'static str>,
    pub reaches_out: Vec<&'static str>,
    pub tokens: Vec<&'static str>,
}

fn vba_facts(b: &[u8]) -> Option<VbaFacts> {
    let f = extract::facts(b);
    if f.vba.is_empty() && !f.vba_unreadable {
        return None;
    }
    let all = f.vba.iter().map(|m| m.source.to_ascii_lowercase()).collect::<Vec<_>>().join("\n");
    let seen = |words: &[&'static str]| words.iter().copied().filter(|w| all.contains(w)).collect();
    Some(VbaFacts {
        modules: f.vba.len(),
        bytes: all.len(),
        unreadable: f.vba_unreadable,
        auto_exec: seen(crate::AUTO_EXEC),
        reaches_out: seen(crate::REACHES_OUT),
        tokens: text_facts(all.as_bytes()).tokens,
    })
}

#[derive(Debug, Serialize)]
pub struct LnkFacts {
    /// Extension of the target (exe, dll, ...), not the path.
    pub target_ext: String,
    pub arguments_len: usize,
    pub argument_tokens: Vec<&'static str>,
}

pub fn magic(b: &[u8]) -> &'static str {
    if b.starts_with(&[0xD0, 0xCF, 0x11, 0xE0]) {
        "ole"
    } else if b.starts_with(b"PK\x03\x04") || b.starts_with(b"PK\x05\x06") {
        "zip"
    } else if pe::is_pe(b) {
        "pe"
    } else if b.starts_with(b"MZ") {
        "mz"
    } else if b.starts_with(b"%PDF") || b.get(..1024).is_some_and(|h| memchr::memmem::find(h, b"%PDF-").is_some()) {
        "pdf"
    } else if b.starts_with(b"Rar!\x1a\x07") {
        "rar"
    } else if b.starts_with(b"7z\xbc\xaf\x27\x1c") {
        "7z"
    } else if b.get(0x8001..0x8006) == Some(b"CD001") || b.get(0x9001..0x9006) == Some(b"CD001") {
        "iso"
    } else if b.starts_with(&[0x1f, 0x8b]) {
        "gzip"
    } else if b.starts_with(b"MSCF") {
        "cab"
    } else if b.starts_with(&[0x4c, 0, 0, 0, 0x01, 0x14, 0x02, 0]) {
        "lnk"
    } else if tar::is_tar(b) {
        "tar"
    } else if looks_like_text(b) {
        "text"
    } else {
        "other"
    }
}

fn looks_like_text(b: &[u8]) -> bool {
    let head = &b[..b.len().min(4096)];
    if head.is_empty() {
        return false;
    }
    if head.starts_with(&[0xFF, 0xFE]) || head.starts_with(&[0xFE, 0xFF]) {
        return true;
    }
    let bad = head.iter().filter(|&&c| c < 0x09 || (0x0e..0x20).contains(&c)).count();
    bad * 100 < head.len()
}

fn text_facts(b: &[u8]) -> Text {
    let t = if b.starts_with(&[0xFF, 0xFE]) {
        let u: Vec<u16> = b[2..].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&u)
    } else {
        String::from_utf8_lossy(b).into_owned()
    };
    let lower = t.to_lowercase();
    let mut lines = 0;
    let mut longest_line = 0;
    for l in t.lines() {
        lines += 1;
        longest_line = longest_line.max(l.chars().count());
    }
    let chars = t.chars().count().max(1);
    let alnum = t.chars().filter(|c| c.is_alphanumeric()).count();
    let longest_token = t
        .split(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == ';' || c == '(' || c == ')' || c == ',')
        .map(|w| w.len())
        .max()
        .unwrap_or(0);
    let tokens = SCRIPT_TOKENS
        .iter()
        .copied()
        .filter(|k| {
            if *k == "iex" {
                // A whole word only: "iex" is inside many ordinary words.
                lower.split(|c: char| !c.is_ascii_alphanumeric() && c != '-').any(|w| w == "iex")
            } else {
                lower.contains(k)
            }
        })
        .collect();
    Text {
        lines,
        longest_line,
        alnum: ((alnum as f64 / chars as f64) * 100.0).round() as f32 / 100.0,
        longest_token,
        tokens,
    }
}

fn ole_paths(b: &[u8]) -> Vec<String> {
    let Ok(comp) = cfb::CompoundFile::open(std::io::Cursor::new(b)) else { return Vec::new() };
    comp.walk().take(60).map(|e| e.path().to_string_lossy().into_owned()).collect()
}

pub fn facts(name: &str, b: &[u8]) -> Facts {
    let ext = name.rsplit_once('.').map(|(_, x)| x.to_ascii_lowercase()).unwrap_or_default();
    let m = magic(b);
    let zip = if m == "zip" {
        extract::ZipReader::open(b, 50)
            .map(|z| z.entries.into_iter().map(|e| ZipName { name: base(&e.name), size: e.size, encrypted: e.encrypted, hidden: e.hidden }).collect())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let msi = if m == "ole" { msi::shape(b) } else { None };
    let commands = msi.as_ref().map(|s| s.commands.clone()).filter(|c| !c.is_empty());
    Facts {
        sha256: hex::encode(Sha256::digest(b)),
        size: b.len() as u64,
        ext,
        magic: m,
        entropy: pe::entropy(&b[..b.len().min(8 << 20)]),
        pe: if m == "pe" { pe::parse(b) } else { None },
        zip,
        rar: if m == "rar" {
            rar::list(b).entries.into_iter().filter(|e| !e.dir).take(50).map(|e| ZipName { name: e.name, size: e.size, encrypted: e.encrypted, hidden: false }).collect()
        } else {
            Vec::new()
        },
        archive: match m {
            "7z" => sevenz::list(b).entries.into_iter().take(50).map(|e| ZipName { name: base(&e.name), size: e.size, encrypted: e.encrypted, hidden: e.hidden }).collect(),
            "cab" => cabinet::list(b).files.into_iter().take(50).map(|f| ZipName { name: base(&f.name), size: f.size as u64, encrypted: false, hidden: f.hidden }).collect(),
            "tar" => tar::list(b).into_iter().take(50).map(|e| ZipName { name: base(&e.name), size: e.size as u64, encrypted: false, hidden: false }).collect(),
            _ => Vec::new(),
        },
        text: commands.map(|c| text_facts(c.as_bytes())).or_else(|| (m == "text").then(|| text_facts(&b[..b.len().min(4 << 20)]))),
        msi,
        ole: if m == "ole" { ole_paths(b) } else { Vec::new() },
        pdf: (m == "pdf").then(|| pdf::keys(b)),
        vba: if m == "ole" || m == "zip" { vba_facts(b) } else { None },
        iso: if m == "iso" { iso::list(b).into_iter().take(100).map(|e| (e.path, e.size as u64, e.hidden)).collect() } else { Vec::new() },
        lnk: if m == "lnk" {
            heur::parse_lnk(b).map(|l| LnkFacts {
                target_ext: l.target.rsplit_once('.').map(|(_, x)| x.to_ascii_lowercase()).unwrap_or_default(),
                arguments_len: l.arguments.chars().count(),
                argument_tokens: text_facts(l.arguments.as_bytes()).tokens,
            })
        } else {
            None
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic_names_common_containers() {
        assert_eq!(magic(b"%PDF-1.7\n"), "pdf");
        assert_eq!(magic(b"Rar!\x1a\x07\x01\x00"), "rar");
        assert_eq!(magic(b"7z\xbc\xaf\x27\x1c\x00\x04"), "7z");
        assert_eq!(magic(b"var a = 1;\r\n"), "text");
        assert_eq!(magic(&[0u8, 1, 2, 3, 4, 5]), "other");
        let mut iso = vec![0u8; 0x8006];
        iso[0x8001..0x8006].copy_from_slice(b"CD001");
        assert_eq!(magic(&iso), "iso");
    }

    #[test]
    fn script_facts_are_flags_not_content() {
        let f = facts("a.js", b"var s = new ActiveXObject('WScript.Shell'); s.Run('powershell -w hidden IEX ...');");
        let t = f.text.unwrap();
        assert!(t.tokens.contains(&"activexobject") && t.tokens.contains(&"wscript.shell") && t.tokens.contains(&"iex"));
        assert!(t.tokens.contains(&"-w hidden"));
        assert!(!t.tokens.contains(&"http://"));
        let plain = facts("a.txt", b"the index of experience");
        assert!(!plain.text.unwrap().tokens.contains(&"iex"));
    }
}
