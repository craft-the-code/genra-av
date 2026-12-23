//! Windows programs (PE files): a small reader for the facts the heuristics and the detection
//! report need, never a loader. Every offset is checked against the file; a field that points
//! outside it ends that part of the reading, not the whole file. Caps keep a hostile header (a
//! million sections, an endless import list) from costing more than a normal program.

use serde::Serialize;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

const MAX_SECTIONS: usize = 96;
const MAX_DLLS: usize = 256;
const MAX_FUNCTIONS: usize = 4096;
const MAX_NAME: usize = 256;
/// Most section bytes measured for entropy per file: ninety sections may all claim the whole file.
const MAX_ENTROPY_BYTES: usize = 256 * 1024 * 1024;

/// Imports worth naming in a report: process injection, keyboard hooks, downloads, privilege
/// changes. Lower case, without the A/W suffix.
const NOTABLE: &[&str] = &[
    "virtualalloc",
    "virtualallocex",
    "virtualprotect",
    "writeprocessmemory",
    "readprocessmemory",
    "createremotethread",
    "ntunmapviewofsection",
    "zwunmapviewofsection",
    "queueuserapc",
    "setthreadcontext",
    "setwindowshookex",
    "getasynckeystate",
    "isdebuggerpresent",
    "checkremotedebuggerpresent",
    "urldownloadtofile",
    "internetopenurl",
    "internetreadfile",
    "winhttpopen",
    "httpsendrequest",
    "shellexecute",
    "shellexecuteex",
    "winexec",
    "createprocess",
    "loadlibrary",
    "getprocaddress",
    "regsetvalueex",
    "adjusttokenprivileges",
    "cryptencrypt",
    "cryptacquirecontext",
    "bcryptencrypt",
];

/// Section names packers and protectors leave behind.
const PACKER_SECTIONS: &[(&str, &str)] = &[
    ("upx0", "UPX"),
    ("upx1", "UPX"),
    (".aspack", "ASPack"),
    (".adata", "ASPack"),
    (".mpress1", "MPRESS"),
    (".mpress2", "MPRESS"),
    (".themida", "Themida"),
    (".winlice", "WinLicense"),
    (".vmp0", "VMProtect"),
    (".vmp1", "VMProtect"),
    (".enigma1", "Enigma"),
    (".enigma2", "Enigma"),
    (".petite", "Petite"),
    (".nsp0", "NsPack"),
    (".nsp1", "NsPack"),
    ("pec2", "PECompact"),
    (".pec2", "PECompact"),
    (".perplex", "Perplex"),
    (".upack", "Upack"),
    (".yp", "Y0da"),
    (".packed", "packed"),
];

/// Size of the pieces a program is cut into to tell random-looking data from filler.
const BLOCK: usize = 4096;
/// Most resource entries looked at (icons, dialogs, version data: real programs have hundreds).
const MAX_RESOURCES: usize = 4096;

/// Starts of formats that are compressed by design: a program full of pictures, fonts or archives
/// looks as random as an encrypted payload. Four bytes at least, so chance hits stay rare.
const COMPRESSED_FORMATS: &[&[u8]] = &[
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff\xe0",
    b"\xff\xd8\xff\xe1",
    b"\xff\xd8\xff\xdb",
    b"PK\x03\x04",
    b"7z\xbc\xaf\x27\x1c",
    b"Rar!\x1a\x07",
    b"\x1f\x8b\x08\x00",
    b"\x1f\x8b\x08\x08",
    b"\xfd7zXZ\x00",
    b"\x28\xb5\x2f\xfd",
    b"\x04\x22\x4d\x18",
    b"MSCF\x00\x00\x00\x00",
    b"wOF2",
    b"wOFF",
    b"OggS",
    b"ftypisom",
    b"ftypmp42",
    b"costura.",
    b"python3",
    b"NullsoftInst",
];

/// Publishers whose Windows programs are always signed, as they write their name in the version
/// information. A program that claims one of them without a signature is dressed up.
const ALWAYS_SIGNED: &[&str] = &[
    "Google LLC",
    "Google Inc.",
    "Adobe Inc.",
    "Adobe Systems Incorporated",
    "Mozilla Corporation",
    "Zoom Video Communications, Inc.",
    "Telegram FZ-LLC",
    "Valve Corporation",
    "Dropbox, Inc.",
    "TeamViewer Germany GmbH",
    "VNG Corp.",
    "VNG Corporation",
];

/// Markers .NET obfuscators write into the assemblies they protect.
const DOTNET_OBFUSCATORS: &[(&[u8], &str)] = &[
    (b"ConfusedByAttribute", "ConfuserEx"),
    (b"SmartAssembly.Attributes", "SmartAssembly"),
    (b"DotfuscatorAttribute", "Dotfuscator"),
    (b"BabelObfuscatorAttribute", "Babel"),
    (b"ObfuscatedByGoliath", "Goliath"),
    (b"Xenocode.Client", "Xenocode"),
    (b"Eazfuscator", "Eazfuscator"),
    (b"CryptoObfuscator", "Crypto Obfuscator"),
];

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Section {
    pub name: String,
    pub raw_size: u32,
    pub virtual_size: u32,
    /// Shannon entropy of the raw bytes, 0 to 8 (8 is random: compressed or encrypted).
    pub entropy: f32,
    pub exec: bool,
    pub write: bool,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct Pe {
    pub is_64: bool,
    pub dll: bool,
    /// 2 is a window program, 3 a console program; others (drivers, EFI) are rare in mail.
    pub subsystem: u16,
    pub timestamp: u32,
    pub sections: Vec<Section>,
    /// Section holding the entry point; `None` when it points outside every section.
    pub entry_section: Option<String>,
    pub entry_in_writable: bool,
    pub entry_in_last: bool,
    pub dlls: Vec<String>,
    pub functions: usize,
    pub notable_imports: Vec<String>,
    /// An Authenticode signature is present (who signed is not checked here: the machine crate's
    /// signed-file rail asks Windows).
    pub signed: bool,
    /// The signature was made for a different file: its digest is not this file's. Copying a
    /// certificate table from a real program is a common trick; a patched program looks the same.
    pub signature_altered: bool,
    pub dotnet: bool,
    pub dotnet_obfuscator: Option<String>,
    pub has_version_info: bool,
    pub has_exports: bool,
    /// Bytes after the last section, not counting the signature.
    pub overlay: u64,
    pub overlay_entropy: f32,
    /// A known installer or self-extractor (its overlay is an archive, high entropy by design).
    pub installer: Option<String>,
    pub packer: Option<String>,
    /// Bytes of executable sections with entropy above 7.2, over all executable bytes.
    pub packed_ratio: f32,
    /// Share of the file (4 KB pieces, 0 to 1) that looks encrypted or compressed.
    pub random_ratio: f32,
    /// The file holds a format that is compressed by design (pictures, archives, fonts).
    pub compressed_formats: bool,
    /// Bytes in pieces that are nothing but one repeated value: padding.
    pub filler: u64,
    /// Bytes of the largest whole program found in the resources.
    pub embedded_program: u64,
    /// A compiled AutoIt script.
    pub autoit: bool,
    /// The version information names a publisher that always signs its programs.
    pub claims_publisher: Option<&'static str>,
    /// What its maker called the file (OriginalFilename). Not in the facts: they carry no text
    /// from inside a sample.
    #[serde(skip)]
    pub original_name: Option<String>,
    #[serde(skip)]
    pub product_name: Option<String>,
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o.checked_add(4)?)?.try_into().ok()?))
}

fn u64_at(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o.checked_add(8)?)?.try_into().ok()?))
}

/// Shannon entropy in bits per byte.
pub fn entropy(b: &[u8]) -> f32 {
    if b.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &x in b {
        counts[x as usize] += 1;
    }
    let n = b.len() as f64;
    let e: f64 = counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum();
    ((e * 100.0).round() as f32 / 100.0).abs()
}

enum Block {
    Random,
    Filler,
    Other,
}

/// What one block looks like. Every program is read this way whole, so the sum of `n log2 n` over the
/// byte counts comes from a table instead of a logarithm per count.
fn block_kind(block: &[u8; BLOCK]) -> Block {
    static N_LOG_N: std::sync::LazyLock<Vec<f32>> = std::sync::LazyLock::new(|| (0..=BLOCK).map(|n| if n < 2 { 0.0 } else { n as f32 * (n as f32).log2() }).collect());
    // Four tables, added up afterwards: runs of one byte value do not wait for each other.
    let mut counts = [[0u16; 256]; 4];
    for four in block.as_chunks::<4>().0 {
        for (table, &c) in counts.iter_mut().zip(four) {
            table[c as usize] += 1;
        }
    }
    let table = &*N_LOG_N;
    let mut sum = 0.0;
    for v in 0..256 {
        let n = counts.iter().map(|t| t[v] as usize).sum::<usize>();
        if n == BLOCK {
            return Block::Filler;
        }
        sum += table[n];
    }
    // Shannon entropy: log2(size) minus the sum over the size.
    if (BLOCK as f32).log2() - sum / BLOCK as f32 >= 7.8 { Block::Random } else { Block::Other }
}

/// A plain `MZ ... PE\0\0` file (the scanner calls this before anything else here).
pub fn is_pe(b: &[u8]) -> bool {
    b.starts_with(b"MZ")
        && u32_at(b, 0x3c)
            .and_then(|o| b.get(o as usize..(o as usize).checked_add(4)?))
            .is_some_and(|sig| sig == b"PE\0\0")
}

struct Raw {
    va: u32,
    vsize: u32,
    ptr: u32,
    size: u32,
}

fn rva_to_offset(raws: &[Raw], rva: u32) -> Option<usize> {
    raws.iter().find_map(|s| {
        let span = s.vsize.max(s.size);
        (rva >= s.va && rva - s.va < span && rva - s.va < s.size).then(|| s.ptr as usize + (rva - s.va) as usize)
    })
}

fn c_string(b: &[u8], o: usize) -> Option<String> {
    let rest = b.get(o..)?;
    let end = rest.iter().take(MAX_NAME).position(|&c| c == 0)?;
    Some(String::from_utf8_lossy(&rest[..end]).into_owned())
}

fn base_name(f: &str) -> String {
    let l = f.to_ascii_lowercase();
    match l.strip_suffix('a').or_else(|| l.strip_suffix('w')) {
        Some(s) if NOTABLE.contains(&s) => s.to_string(),
        _ => l,
    }
}

pub fn parse(b: &[u8]) -> Option<Pe> {
    if !is_pe(b) {
        return None;
    }
    let nt = u32_at(b, 0x3c)? as usize;
    let fh = nt + 4;
    let n_sections = u16_at(b, fh + 2)? as usize;
    let timestamp = u32_at(b, fh + 4)?;
    let opt_size = u16_at(b, fh + 16)? as usize;
    let characteristics = u16_at(b, fh + 18)?;
    let opt = fh + 20;
    let magic = u16_at(b, opt)?;
    let is_64 = match magic {
        0x10b => false,
        0x20b => true,
        _ => return None,
    };
    let entry = u32_at(b, opt + 16).unwrap_or(0);
    let subsystem = u16_at(b, opt + 68).unwrap_or(0);
    let (count_at, dirs_at) = if is_64 { (opt + 108, opt + 112) } else { (opt + 92, opt + 96) };
    let n_dirs = u32_at(b, count_at).unwrap_or(0).min(16) as usize;
    let dir = |i: usize| -> (u32, u32) {
        if i >= n_dirs {
            return (0, 0);
        }
        (u32_at(b, dirs_at + i * 8).unwrap_or(0), u32_at(b, dirs_at + i * 8 + 4).unwrap_or(0))
    };

    let mut pe = Pe {
        is_64,
        dll: characteristics & 0x2000 != 0,
        subsystem,
        timestamp,
        ..Pe::default()
    };

    let mut raws = Vec::new();
    let table = opt + opt_size;
    let mut exec_bytes = 0u64;
    let mut packed_bytes = 0u64;
    let mut end_of_sections = 0u64;
    let mut measured = 0usize;
    for i in 0..n_sections.min(MAX_SECTIONS) {
        let h = table + i * 40;
        let Some(name_bytes) = b.get(h..h + 8) else { break };
        let name: String = String::from_utf8_lossy(name_bytes).trim_end_matches('\0').to_string();
        let (Some(vsize), Some(va), Some(size), Some(ptr), Some(flags)) =
            (u32_at(b, h + 8), u32_at(b, h + 12), u32_at(b, h + 16), u32_at(b, h + 20), u32_at(b, h + 36))
        else {
            break;
        };
        let start = (ptr as usize).min(b.len());
        let data = &b[start..start.saturating_add(size as usize).min(b.len())];
        let data = &data[..data.len().min(MAX_ENTROPY_BYTES - measured)];
        measured += data.len();
        let e = entropy(data);
        let exec = flags & 0x2000_0000 != 0 || flags & 0x0000_0020 != 0;
        let write = flags & 0x8000_0000 != 0;
        if exec {
            exec_bytes += data.len() as u64;
            if e > 7.2 {
                packed_bytes += data.len() as u64;
            }
        }
        if size > 0 {
            end_of_sections = end_of_sections.max(ptr as u64 + size as u64);
        }
        let lower = name.to_ascii_lowercase();
        if pe.packer.is_none() {
            pe.packer = PACKER_SECTIONS.iter().find(|(s, _)| lower == *s).map(|(_, p)| p.to_string());
        }
        raws.push(Raw { va, vsize, ptr, size });
        pe.sections.push(Section { name, raw_size: size, virtual_size: vsize, entropy: e, exec, write });
    }
    pe.packed_ratio = if exec_bytes > 0 { ((packed_bytes as f64 / exec_bytes as f64) * 100.0).round() as f32 / 100.0 } else { 0.0 };

    if let Some(i) = raws.iter().position(|s| entry >= s.va && entry - s.va < s.vsize.max(s.size)) {
        pe.entry_section = Some(pe.sections[i].name.clone());
        pe.entry_in_writable = pe.sections[i].write;
        pe.entry_in_last = i + 1 == raws.len();
    }

    pe.has_exports = dir(0).0 != 0;
    let (sec_off, sec_size) = dir(4);
    pe.signed = sec_off != 0 && sec_size >= 8 && b.get(sec_off as usize..(sec_off as usize).saturating_add(sec_size as usize)).is_some_and(is_signature);
    pe.dotnet = dir(14).0 != 0;

    // Imports.
    let (imp, _) = dir(1);
    if imp != 0
        && let Some(mut d) = rva_to_offset(&raws, imp) {
            let thunk = if is_64 { 8 } else { 4 };
            for _ in 0..MAX_DLLS {
                let (Some(oft), Some(name_rva), Some(ft)) = (u32_at(b, d), u32_at(b, d + 12), u32_at(b, d + 16)) else { break };
                if oft == 0 && name_rva == 0 && ft == 0 {
                    break;
                }
                if let Some(name) = rva_to_offset(&raws, name_rva).and_then(|o| c_string(b, o)) {
                    pe.dlls.push(name.to_ascii_lowercase());
                }
                let list = if oft != 0 { oft } else { ft };
                if let Some(mut t) = rva_to_offset(&raws, list) {
                    while pe.functions < MAX_FUNCTIONS {
                        let v = if is_64 { u64_at(b, t) } else { u32_at(b, t).map(u64::from) };
                        let Some(v) = v.filter(|&v| v != 0) else { break };
                        pe.functions += 1;
                        let ordinal = if is_64 { v >> 63 == 1 } else { v >> 31 == 1 };
                        if !ordinal
                            && let Some(f) = rva_to_offset(&raws, (v & 0x7fff_ffff) as u32).and_then(|o| c_string(b, o + 2)) {
                                let f = base_name(&f);
                                if NOTABLE.contains(&f.as_str()) && !pe.notable_imports.contains(&f) {
                                    pe.notable_imports.push(f);
                                }
                            }
                        t += thunk;
                    }
                }
                d += 20;
            }
        }

    let (res, _) = dir(2);
    if let Some(root) = (res != 0).then(|| rva_to_offset(&raws, res)).flatten() {
        for (kind, data) in resources(b, &raws, root) {
            if kind == Some(16) {
                pe.has_version_info = true;
                pe.claims_publisher = pe.claims_publisher.or_else(|| version_text(data, "CompanyName").and_then(|v| ALWAYS_SIGNED.iter().copied().find(|p| v == *p)));
                pe.original_name = pe.original_name.take().or_else(|| version_text(data, "OriginalFilename"));
                pe.product_name = pe.product_name.take().or_else(|| version_text(data, "ProductName"));
            }
            // Droppers often put a length before the program they carry.
            if (0..=16).any(|o| data.get(o..).is_some_and(is_pe)) {
                pe.embedded_program = pe.embedded_program.max(data.len() as u64);
            }
        }
    }

    // Overlay: bytes after the sections, without the signature (which sits at the end).
    let mut end = b.len() as u64;
    if pe.signed && sec_off as u64 >= end_of_sections {
        end = end.min(sec_off as u64);
    }
    if end > end_of_sections && end_of_sections > 0 {
        let o = &b[end_of_sections as usize..end as usize];
        pe.overlay = o.len() as u64;
        pe.overlay_entropy = entropy(&o[..o.len().min(1 << 20)]);
        pe.installer = installer(o, b);
    } else {
        pe.installer = installer(&[], b);
    }

    if pe.signed {
        pe.signature_altered = !signature_covers(b, opt + 64, dirs_at + 4 * 8, sec_off as usize, sec_size as usize);
    }
    let body = if pe.signed { &b[..(sec_off as usize).min(b.len())] } else { b };
    let mut random = 0u64;
    let (blocks, rest) = body.as_chunks::<BLOCK>();
    for block in blocks {
        match block_kind(block) {
            Block::Random => random += BLOCK as u64,
            Block::Filler => pe.filler += BLOCK as u64,
            Block::Other => {}
        }
    }
    if rest.first().is_some_and(|f| rest.iter().all(|c| c == f)) {
        pe.filler += rest.len() as u64;
    }
    pe.random_ratio = ((random as f64 / body.len().max(1) as f64) * 100.0).round() as f32 / 100.0;
    // Only worth the search when something looks random.
    pe.compressed_formats = pe.random_ratio >= 0.2 && COMPRESSED_FORMATS.iter().any(|m| memchr::memmem::find(b, m).is_some());
    pe.autoit = memchr::memmem::find(b, b"AU3!EA06").is_some() || memchr::memmem::find(b, b"AU3!EA05").is_some();

    if pe.dotnet {
        pe.dotnet_obfuscator = DOTNET_OBFUSCATORS
            .iter()
            .find(|(m, _)| memchr::memmem::find(b, m).is_some())
            .map(|(_, n)| n.to_string());
    }
    Some(pe)
}

/// The resource leaves (type id when it has one, data), read three levels deep: type, name, language.
fn resources<'a>(b: &'a [u8], raws: &[Raw], root: usize) -> Vec<(Option<u32>, &'a [u8])> {
    let mut out = Vec::new();
    let mut left = MAX_RESOURCES;
    let mut stack = vec![(root, 0usize, None)];
    while let Some((at, depth, kind)) = stack.pop() {
        let entries = u16_at(b, at.saturating_add(12)).unwrap_or(0) as usize + u16_at(b, at.saturating_add(14)).unwrap_or(0) as usize;
        for i in 0..entries {
            if left == 0 {
                return out;
            }
            left -= 1;
            let e = at + 16 + i * 8;
            let (Some(id), Some(off)) = (u32_at(b, e), u32_at(b, e + 4)) else { break };
            let kind = if depth == 0 { (id >> 31 == 0).then_some(id) } else { kind };
            let next = root + (off & 0x7fff_ffff) as usize;
            if off >> 31 == 1 {
                if depth < 2 {
                    stack.push((next, depth + 1, kind));
                }
            } else if let (Some(rva), Some(size)) = (u32_at(b, next), u32_at(b, next + 4))
                && let Some(o) = rva_to_offset(raws, rva)
                && o <= b.len()
            {
                out.push((kind, &b[o..o.saturating_add(size as usize).min(b.len())]));
            }
        }
    }
    out
}

/// One value of a version resource ("CompanyName", "OriginalFilename").
fn version_text(version: &[u8], key: &str) -> Option<String> {
    let version = &version[..version.len().min(64 * 1024)];
    let key: Vec<u8> = key.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
    let at = memchr::memmem::find(version, &key)? + key.len();
    // The value starts on the next 4-byte boundary, so up to two zero characters come first.
    let value: Vec<u16> = version[at..].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).skip_while(|&c| c == 0).take_while(|&c| c != 0).take(80).collect();
    Some(String::from_utf16_lossy(&value).trim().to_string()).filter(|v| !v.is_empty())
}

/// The table starts with an Authenticode entry: a PKCS #7 "signed data" message with a digest this
/// reader knows. Anything else (a few zero bytes) is no signature, and the program counts as unsigned.
/// Whether the signer is real is not settled here: that takes the system's root certificates.
fn is_signature(cert: &[u8]) -> bool {
    const SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
    const DIGESTS: &[&[u8]] = &[&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02], &[0x2b, 0x0e, 0x03, 0x02, 0x1a], &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05]];
    u16_at(cert, 6) == Some(2)
        && cert.get(8) == Some(&0x30)
        && cert.get(..64).is_some_and(|h| memchr::memmem::find(h, SIGNED_DATA).is_some())
        && DIGESTS.iter().any(|d| memchr::memmem::find(cert, d).is_some())
}

/// Whether the certificate table holds this file's own Authenticode digest: the hash of everything
/// but the checksum, the certificate table's directory entry and the table itself. The digest is
/// looked for as bytes, which needs no ASN.1 reader and cannot wrongly accuse a real signature.
fn signature_covers(b: &[u8], checksum_at: usize, cert_entry_at: usize, cert_at: usize, cert_size: usize) -> bool {
    let (Some(head), Some(middle), Some(body), Some(cert)) =
        (b.get(..checksum_at), b.get(checksum_at + 4..cert_entry_at), b.get(cert_entry_at + 8..cert_at), b.get(cert_at..cert_at + cert_size))
    else {
        // Headers that overlap: not something a signing tool wrote.
        return false;
    };
    let tail = &b[cert_at + cert_size..];
    fn digest<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
        let mut h = D::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().to_vec()
    }
    let parts = [head, middle, body, tail];
    let in_cert = |d: Vec<u8>| memchr::memmem::find(cert, &d).is_some();
    // The digest's algorithm is named in the table (its object identifier), so usually one runs.
    let names = |oid: &[u8]| memchr::memmem::find(cert, oid).is_some();
    (names(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]) && in_cert(digest::<Sha256>(&parts)))
        || (names(&[0x2b, 0x0e, 0x03, 0x02, 0x1a]) && in_cert(digest::<Sha1>(&parts)))
        || (names(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02]) && in_cert(digest::<Sha384>(&parts)))
        || (names(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03]) && in_cert(digest::<Sha512>(&parts)))
        // MD5 signatures (before 2009) are not checked: said to cover rather than accused.
        || !names(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02]) && !names(&[0x2b, 0x0e, 0x03, 0x02, 0x1a])
}

/// NSIS, Inno Setup, InstallShield, WiX burn, 7-Zip and WinRAR self-extractors: legitimate
/// software ships this way, and their compressed payload must not read as "packed".
fn installer(overlay: &[u8], whole: &[u8]) -> Option<String> {
    let head = &overlay[..overlay.len().min(64 * 1024)];
    let find = |hay: &[u8], m: &[u8]| memchr::memmem::find(hay, m).is_some();
    let tail = &whole[whole.len().saturating_sub(4 << 20)..];
    let s = if find(head, b"NullsoftInst") {
        "NSIS"
    } else if find(whole, b"Inno Setup Setup Data") || find(head, b"zlb\x1a") {
        "Inno Setup"
    } else if head.starts_with(b"7z\xbc\xaf\x27\x1c") || find(&whole[..whole.len().min(1 << 20)], b"7-Zip SFX") {
        "7-Zip SFX"
    } else if head.starts_with(b"Rar!\x1a\x07") || find(&whole[..whole.len().min(1 << 20)], b"WinRAR SFX") {
        "WinRAR SFX"
    } else if find(tail, b"InstallShield") {
        "InstallShield"
    } else if find(whole, b".wixburn") {
        "WiX Burn"
    } else if head.starts_with(b"PK\x03\x04") {
        "zip SFX"
    } else {
        return None;
    };
    Some(s.to_string())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A minimal PE32 with the given sections (name, flags, raw bytes) and optional imports.
    pub fn build(sections: &[(&str, u32, Vec<u8>)], imports: &[(&str, &[&str])], dll: bool) -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[0..2].copy_from_slice(b"MZ");
        b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        let fh = 0x84;
        b[fh..fh + 2].copy_from_slice(&0x14cu16.to_le_bytes());
        let n = sections.len() + usize::from(!imports.is_empty());
        b[fh + 2..fh + 4].copy_from_slice(&(n as u16).to_le_bytes());
        b[fh + 16..fh + 18].copy_from_slice(&224u16.to_le_bytes());
        let ch: u16 = 0x0102 | if dll { 0x2000 } else { 0 };
        b[fh + 18..fh + 20].copy_from_slice(&ch.to_le_bytes());
        let opt = fh + 20;
        b[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes());
        b[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        b[opt + 68..opt + 70].copy_from_slice(&2u16.to_le_bytes());
        b[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes());
        let table = opt + 224;
        let mut va = 0x1000u32;
        let mut ptr = 0x400u32;
        let mut body = Vec::new();
        for (i, (name, flags, data)) in sections.iter().enumerate() {
            let h = table + i * 40;
            let mut nm = [0u8; 8];
            nm[..name.len().min(8)].copy_from_slice(&name.as_bytes()[..name.len().min(8)]);
            b[h..h + 8].copy_from_slice(&nm);
            b[h + 8..h + 12].copy_from_slice(&(data.len() as u32).to_le_bytes());
            b[h + 12..h + 16].copy_from_slice(&va.to_le_bytes());
            b[h + 16..h + 20].copy_from_slice(&(data.len() as u32).to_le_bytes());
            b[h + 20..h + 24].copy_from_slice(&ptr.to_le_bytes());
            b[h + 36..h + 40].copy_from_slice(&flags.to_le_bytes());
            body.extend_from_slice(data);
            va += (data.len() as u32).div_ceil(0x1000).max(1) * 0x1000;
            ptr += data.len() as u32;
        }
        if !imports.is_empty() {
            // .idata: descriptors, then names and thunks, all addressed from this section's start.
            let base = va;
            let mut sec = vec![0u8; (imports.len() + 1) * 20];
            for (i, (dll, funcs)) in imports.iter().enumerate() {
                let name_rva = base + sec.len() as u32;
                sec.extend_from_slice(dll.as_bytes());
                sec.push(0);
                let mut hints = Vec::new();
                for f in funcs.iter() {
                    hints.push(base + sec.len() as u32);
                    sec.extend_from_slice(&[0, 0]);
                    sec.extend_from_slice(f.as_bytes());
                    sec.push(0);
                }
                let thunks = base + sec.len() as u32;
                for h in hints {
                    sec.extend_from_slice(&h.to_le_bytes());
                }
                sec.extend_from_slice(&[0; 4]);
                let d = i * 20;
                sec[d..d + 4].copy_from_slice(&thunks.to_le_bytes());
                sec[d + 12..d + 16].copy_from_slice(&name_rva.to_le_bytes());
                sec[d + 16..d + 20].copy_from_slice(&thunks.to_le_bytes());
            }
            let h = table + sections.len() * 40;
            b[h..h + 6].copy_from_slice(b".idata");
            b[h + 8..h + 12].copy_from_slice(&(sec.len() as u32).to_le_bytes());
            b[h + 12..h + 16].copy_from_slice(&va.to_le_bytes());
            b[h + 16..h + 20].copy_from_slice(&(sec.len() as u32).to_le_bytes());
            b[h + 20..h + 24].copy_from_slice(&ptr.to_le_bytes());
            b[h + 36..h + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());
            b[opt + 96 + 8..opt + 96 + 12].copy_from_slice(&va.to_le_bytes());
            b[opt + 96 + 12..opt + 96 + 16].copy_from_slice(&(sec.len() as u32).to_le_bytes());
            body.extend_from_slice(&sec);
        }
        b.extend_from_slice(&body);
        b
    }

    /// [`build`] with a resource section: each entry is a type id and its data.
    pub fn with_resources(sections: &[(&str, u32, Vec<u8>)], imports: &[(&str, &[&str])], entries: &[(u32, &[u8])]) -> Vec<u8> {
        // The section's address: one page past the ones before it, as `build` lays them out.
        let base = 0x1000 + sections.iter().map(|(_, _, d)| (d.len() as u32).div_ceil(0x1000).max(1) * 0x1000).sum::<u32>();
        let n = entries.len();
        // Root directory, then per entry: name directory, language directory, data entry.
        let root = 16 + n * 8;
        let mut sec = vec![0u8; root + n * (24 + 24 + 16)];
        sec[14..16].copy_from_slice(&(n as u16).to_le_bytes());
        for (i, (kind, data)) in entries.iter().enumerate() {
            let at = root + i * 64;
            let put = |sec: &mut Vec<u8>, o: usize, v: u32| sec[o..o + 4].copy_from_slice(&v.to_le_bytes());
            put(&mut sec, 16 + i * 8, *kind);
            put(&mut sec, 20 + i * 8, 0x8000_0000 | at as u32);
            for (dir, next) in [(at, 0x8000_0000 | (at + 24) as u32), (at + 24, (at + 48) as u32)] {
                sec[dir + 14] = 1;
                put(&mut sec, dir + 16, 1);
                put(&mut sec, dir + 20, next);
            }
            let start = sec.len() as u32;
            put(&mut sec, at + 48, base + start);
            put(&mut sec, at + 52, data.len() as u32);
            sec.extend_from_slice(data);
        }
        let mut all = sections.to_vec();
        all.push((".rsrc", 0x4000_0040, sec));
        let mut b = build(&all, imports, false);
        let dir = 0x84 + 20 + 96 + 2 * 8;
        b[dir..dir + 4].copy_from_slice(&base.to_le_bytes());
        b
    }

    /// A version resource with these values.
    pub fn version(values: &[(&str, &str)]) -> Vec<u8> {
        let mut v = vec![0u8; 6];
        for (key, value) in values {
            v.extend(format!("{key}\0").encode_utf16().flat_map(u16::to_le_bytes));
            v.resize(v.len().next_multiple_of(4), 0);
            v.extend(format!("{value}\0").encode_utf16().flat_map(u16::to_le_bytes));
            v.resize(v.len().next_multiple_of(4), 0);
        }
        v
    }

    /// Appends a certificate table holding the file's own SHA-256 digest (not a real signature).
    pub fn sign(b: &[u8]) -> Vec<u8> {
        let mut b = b.to_vec();
        b.resize(b.len().next_multiple_of(8), 0);
        let opt = 0x84 + 20;
        let entry = opt + 96 + 4 * 8;
        let at = b.len();
        let mut h = Sha256::new();
        h.update(&b[..opt + 64]);
        h.update(&b[opt + 68..entry]);
        h.update(&b[entry + 8..]);
        let mut cert = vec![0, 0, 0, 0, 0, 2, 2, 0, 0x30, 0x82, 0, 0, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
        cert.extend([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]);
        cert.extend_from_slice(&h.finalize());
        cert.resize(cert.len().next_multiple_of(8), 0);
        b[entry..entry + 4].copy_from_slice(&(at as u32).to_le_bytes());
        b[entry + 4..entry + 8].copy_from_slice(&(cert.len() as u32).to_le_bytes());
        b.extend(cert);
        b
    }

    pub fn random(n: usize, seed: u64) -> Vec<u8> {
        let mut x = seed | 1;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    const CODE: u32 = 0x6000_0020;
    const RWX: u32 = 0xE000_0020;

    #[test]
    fn reads_sections_imports_and_entry() {
        let code = b"\x55\x8b\xec".repeat(300);
        let b = build(&[(".text", CODE, code)], &[("KERNEL32.dll", &["VirtualAllocEx", "WriteProcessMemory", "ExitProcess"])], false);
        let pe = parse(&b).expect("a PE");
        assert!(!pe.is_64 && !pe.dll && !pe.signed && !pe.dotnet);
        assert_eq!(pe.subsystem, 2);
        assert_eq!(pe.entry_section.as_deref(), Some(".text"));
        assert_eq!(pe.dlls, ["kernel32.dll"]);
        assert_eq!(pe.functions, 3);
        assert_eq!(pe.notable_imports, ["virtualallocex", "writeprocessmemory"]);
        assert!(pe.sections[0].entropy < 2.0);
        assert_eq!(pe.packer, None);
        assert_eq!(pe.overlay, 0);
    }

    #[test]
    fn packed_sections_and_overlay() {
        let mut b = build(&[("UPX0", RWX, vec![]), ("UPX1", RWX, random(8192, 7))], &[("KERNEL32.DLL", &["LoadLibraryA", "GetProcAddress"])], false);
        b.extend_from_slice(&random(4096, 9));
        let pe = parse(&b).unwrap();
        assert_eq!(pe.packer.as_deref(), Some("UPX"));
        assert!(pe.packed_ratio > 0.9, "{pe:?}");
        assert_eq!(pe.overlay, 4096);
        assert!(pe.overlay_entropy > 7.5);
        assert_eq!(pe.notable_imports, ["loadlibrary", "getprocaddress"]);
    }

    #[test]
    fn hostile_headers_end_the_reading_quietly() {
        assert!(parse(b"MZ").is_none());
        assert!(parse(b"not a program").is_none());
        let good = build(&[(".text", CODE, vec![0x90; 512])], &[("a.dll", &["f"])], true);
        // Every truncation and every single-byte change must parse or refuse, never panic.
        for cut in 0..good.len() {
            let _ = parse(&good[..cut]);
        }
        for i in 0..0x400 {
            let mut b = good.clone();
            b[i] ^= 0xff;
            let _ = parse(&b);
        }
        // A section whose raw data starts near 4 GB, with the import table inside it.
        let mut b = good.clone();
        let idata = 0x80 + 4 + 20 + 224 + 40;
        b[idata + 20..idata + 24].copy_from_slice(&u32::MAX.to_le_bytes());
        b[0x80 + 24 + 96 + 8] = b[0x80 + 24 + 96 + 8].wrapping_add(8);
        let _ = parse(&b);
        // Section count and import list far beyond the caps.
        let mut b = good.clone();
        b[0x86..0x88].copy_from_slice(&u16::MAX.to_le_bytes());
        let _ = parse(&b);
    }

    #[test]
    fn installers_are_named() {
        let mut b = build(&[(".text", CODE, vec![0x90; 512])], &[], false);
        b.extend_from_slice(b"\xef\xbe\xad\xdeNullsoftInst");
        b.extend_from_slice(&random(2048, 3));
        assert_eq!(parse(&b).unwrap().installer.as_deref(), Some("NSIS"));
    }
}
