//! Turns a file's bytes into the facts rules match on: what kind of container it is, and the
//! VBA modules inside it (name + source). OLE2 (.xls/.doc/.ppt and vbaProject.bin) and OOXML
//! zips (.xlsm/.docm/.pptm, also a renamed .xlsx carrying vbaProject.bin) are understood.
//!
//! A VBA project is looked for in every zip member that is an OLE2 file (whatever its name), in
//! every member whose content type says vbaProject, and inside embedded zips and OLE streams that
//! are themselves containers (a few levels deep). Anything that cannot be read to the end (a broken
//! zip, a member over the decompression budget, a claimed VBA part that is not OLE2) sets
//! [`Facts::vba_unreadable`]: suspicious, never clean.

pub(crate) mod opc;

use crate::ovba;
use anyhow::{bail, ensure, Context, Result};
use std::collections::HashSet;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use zip::ZipArchive;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Ole,
    Zip,
    Other,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct VbaModule {
    pub name: String,
    #[serde(skip)]
    pub source: String,
    pub bytes: usize,
}

#[derive(Debug, Default)]
pub struct Facts {
    pub vba: Vec<VbaModule>,
    /// A VBA project was (or may have been) present but could not be read: treat as suspicious,
    /// never as clean.
    pub vba_unreadable: bool,
    /// Excel 4.0 (XLM) macros: macro sheets, and names Excel runs on open/close (Auto_Open…).
    /// Old, but still used by droppers because many scanners only look at VBA.
    pub xlm: Vec<String>,
    /// A BIFF8 workbook whose sheet list is encrypted, so Excel 4.0 macros cannot be checked.
    /// Office files protected with a password look the same; reported for information only.
    pub workbook_encrypted: bool,
    /// A password-protected Office file of today's formats: all of it sits encrypted in one stream.
    pub document_encrypted: bool,
    /// Templates a document loads from outside itself when opened (remote template injection):
    /// the target, an http(s), UNC or file address.
    pub remote_templates: Vec<String>,
    /// A plain archive too large or too deep to look for macros in to the end.
    pub partly: bool,
}

pub(crate) const OLE_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
pub(crate) const ZIP_MAGIC: &[u8; 4] = b"PK\x03\x04";
/// Total bytes decompressed or copied out of one input file, across all its members and nested
/// containers. A zip bomb runs into this and is reported, never silently truncated.
pub const ZIP_BUDGET: u64 = 256 * 1024 * 1024;
/// Most zip entries one package may have (Office files have tens to a few thousand).
pub const MAX_ZIP_ENTRIES: usize = 20_000;
/// Cap on one XML part ([Content_Types].xml, a .rels part, ...).
pub(crate) const XML_CAP: u64 = 64 * 1024 * 1024;
/// Cap on one relationship part or workbook.xml read for the XLM / remote-template checks, and the
/// total for those reads per package: real ones are a few KB.
const META_PART_CAP: u64 = 1024 * 1024;
const META_BUDGET: u64 = 8 * 1024 * 1024;
/// Most of a Workbook stream read to look for Excel 4.0 macros; kept apart from the shared budget.
const WORKBOOK_CAP: u64 = 64 * 1024 * 1024;
/// Containers inside containers (docx → oleObject.bin → Package stream → xlsm ...).
const MAX_NESTING: usize = 4;
const CONTENT_TYPES: &str = "[content_types].xml";

pub fn kind(bytes: &[u8]) -> Kind {
    if bytes.starts_with(&OLE_MAGIC) {
        Kind::Ole
    } else if bytes.starts_with(ZIP_MAGIC) {
        Kind::Zip
    } else {
        Kind::Other
    }
}

pub fn facts(bytes: &[u8]) -> Facts {
    let mut f = Facts::default();
    let mut budget = Budget::new(ZIP_BUDGET);
    match kind(bytes) {
        // An installer is a database, not a document: its streams are read by the archive check.
        Kind::Ole if crate::msi::open(bytes).is_some() => {}
        Kind::Ole => ole_vba(bytes, &mut f, &mut budget, 0),
        Kind::Zip => {
            if zip_vba(bytes, &mut f, &mut budget, 0).is_err() {
                // An Office file we cannot read to the end might hold anything: never call it clean.
                // Java archives with tens of thousands of entries, or names that differ only in
                // case, end up here too: those are no Office files.
                f.vba_unreadable = names_office_parts(bytes);
            }
        }
        Kind::Other => {}
    }
    f
}

/// The zip names the part every Office Open XML file must have, or a macro project. Names are never
/// compressed, so this holds for damaged directories too.
fn names_office_parts(b: &[u8]) -> bool {
    let has = |first: u8, name: &[u8]| {
        memchr::memchr2_iter(first, first.to_ascii_uppercase(), b).any(|i| b.get(i..i + name.len()).is_some_and(|w| w.eq_ignore_ascii_case(name)))
    };
    has(b'[', CONTENT_TYPES.as_bytes()) || has(b'v', b"vbaproject.bin")
}

// ---- plain zip archives (for the archive check in lib.rs) ----

/// One entry of a plain zip, files only.
pub struct ZipEntry {
    /// Path with `/` between folders.
    pub name: String,
    pub size: u64,
    /// Its size inside the archive.
    pub packed: u64,
    pub encrypted: bool,
    /// The Windows "hidden" attribute.
    pub hidden: bool,
}

/// A plain zip read one entry at a time, on the same budget as Office packages (a zip bomb costs a
/// bounded amount and the rest is skipped).
pub struct ZipReader<'a> {
    pub entries: Vec<ZipEntry>,
    at: Vec<usize>,
    zip: ZipArchive<Cursor<&'a [u8]>>,
    budget: Budget,
}

/// Names in the directory of a zip that cannot be opened, read one record at a time.
pub fn zip_names_anyway(b: &[u8]) -> Vec<String> {
    memchr::memmem::find_iter(b, b"PK\x01\x02")
        .take(MAX_ZIP_ENTRIES)
        .filter_map(|at| {
            let n = u16::from_le_bytes(b.get(at + 28..at + 30)?.try_into().ok()?) as usize;
            Some(String::from_utf8_lossy(b.get(at + 46..at + 46 + n.min(1024))?).into_owned())
        })
        .collect()
}

impl ZipReader<'_> {
    /// Files the archive holds, those past the listing's limit included.
    pub fn total(&self) -> usize {
        self.zip.len()
    }

    /// Lists the first `max` files.
    pub fn open(bytes: &[u8], max: usize) -> Result<ZipReader<'_>> {
        let mut zip = open_zip_as(bytes, false)?;
        let (mut entries, mut at) = (Vec::new(), Vec::new());
        for i in 0..zip.len().min(max) {
            let f = zip.by_index_raw(i)?;
            if f.is_dir() {
                continue;
            }
            let name = f.name().map(|n| n.into_owned()).unwrap_or_default().replace('\\', "/");
            // The low byte holds the DOS attributes; tools on other systems leave it (nearly) empty.
            let hidden = f.external_attributes() & 2 != 0;
            entries.push(ZipEntry { name, size: f.size(), packed: f.compressed_size(), encrypted: f.encrypted(), hidden });
            at.push(i);
        }
        Ok(ZipReader { entries, at, zip, budget: Budget::new(ZIP_BUDGET) })
    }

    /// The first bytes of entry `i` start a program, a document or another archive, whatever its name.
    pub fn starts_active(&mut self, i: usize) -> bool {
        let head = self.budget.head(&mut self.zip, self.at[i]).unwrap_or_default();
        head.starts_with(b"MZ") || head.starts_with(&OLE_MAGIC) || head.starts_with(ZIP_MAGIC) || head.starts_with(b"Rar!") || head.starts_with(b"7z\xbc\xaf") || head.starts_with(b"MSCF")
    }

    /// The bytes of entry `i`; `None` when it is encrypted, broken, or over `cap` or the budget.
    pub fn read(&mut self, i: usize, cap: u64) -> Option<Vec<u8>> {
        if self.entries[i].encrypted {
            return None;
        }
        self.budget.read(&mut self.zip, self.at[i], cap).ok()
    }
}

/// An OOXML package (it has `[Content_Types].xml`): read by the Office checks, not as an archive.
pub fn is_office_package(bytes: &[u8]) -> bool {
    open_zip(bytes).map(|ar| content_types_index(&ar).is_some()).unwrap_or(false)
}

/// Calls `f` with each part of an Office package that is itself an RTF document or an OLE2 file
/// (an embedded object), whatever it is named, one at a time and on the usual budget. The VBA
/// project is left out: [`facts`] reads it.
pub fn office_objects(bytes: &[u8], mut f: impl FnMut(&[u8])) {
    let Ok(mut ar) = open_zip(bytes) else { return };
    let mut budget = Budget::new(ZIP_BUDGET);
    for i in 0..ar.len() {
        if name_at(&ar, i).to_ascii_lowercase().ends_with("vbaproject.bin") {
            continue;
        }
        let Ok(head) = budget.head(&mut ar, i) else { continue };
        if (head.starts_with(&OLE_MAGIC) || crate::rtf::is_rtf(&head))
            && let Ok(data) = budget.read(&mut ar, i, 64 * 1024 * 1024)
        {
            f(&data);
        }
    }
}

// ---- zip reading shared with the cleaner ----

/// Most bytes decompressed for one scanned file, everything inside it included. Each reader has a
/// budget of its own, but a zip can hold thousands of small documents that each unpack to the limit.
const SHARED_BUDGET: u64 = 4 * 1024 * 1024 * 1024;
/// Most archive entries scanned for one file, archives inside archives included: thousands of tiny
/// entries, each an archive of thousands more, cost time without costing bytes.
const SHARED_ENTRIES: u32 = 20_000;

thread_local! {
    static STARTED: std::cell::Cell<Option<std::time::Instant>> = const { std::cell::Cell::new(None) };
    static ENTRIES: std::cell::Cell<u32> = const { std::cell::Cell::new(SHARED_ENTRIES) };
    static SHARED: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Runs `f` with one decompression budget for everything it reads on this thread. Nested calls
/// keep the outer one; a panic clears it, since pooled threads are reused.
pub(crate) fn with_shared_budget<T>(f: impl FnOnce() -> T) -> T {
    if SHARED.get().is_some() {
        return f();
    }
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            SHARED.set(None);
            STARTED.set(None);
        }
    }
    SHARED.set(Some(SHARED_BUDGET));
    ENTRIES.set(SHARED_ENTRIES);
    STARTED.set(Some(std::time::Instant::now()));
    let _reset = Reset;
    f()
}

/// Longest one file, everything inside it included, may keep a scan busy. Ordinary files take
/// milliseconds; this ends work on a crafted one that every other limit let through.
const FILE_TIME: std::time::Duration = std::time::Duration::from_secs(60);

/// The file being scanned has used up its time: what is left of it is not looked at.
pub(crate) fn out_of_time() -> bool {
    STARTED.get().is_some_and(|t| t.elapsed() >= FILE_TIME)
}

/// What is left of the shared budget (no limit outside a scan).
pub(crate) fn shared_left() -> u64 {
    if out_of_time() {
        return 0;
    }
    SHARED.get().unwrap_or(u64::MAX)
}

/// Takes one entry from the entry budget; false when it is spent.
pub(crate) fn shared_entry() -> bool {
    let left = ENTRIES.get();
    ENTRIES.set(left.saturating_sub(1));
    left > 0 || SHARED.get().is_none()
}

pub(crate) fn shared_charge(n: u64) {
    if let Some(left) = SHARED.get() {
        SHARED.set(Some(left.saturating_sub(n)));
    }
}

/// Decompression budget for one input file.
pub(crate) struct Budget {
    left: u64,
}

impl Budget {
    pub fn new(total: u64) -> Self {
        Budget { left: total }
    }

    /// Whole member `i`, at most `cap` bytes; over the cap or the budget is an error.
    pub fn read(&mut self, ar: &mut ZipArchive<Cursor<&[u8]>>, i: usize, cap: u64) -> Result<Vec<u8>> {
        let f = ar.by_index(i)?;
        let name = f.name().map(|n| n.into_owned()).unwrap_or_default();
        let limit = cap.min(self.left).min(shared_left());
        ensure!(f.size() <= limit, "{name}: {} bytes is over the {limit}-byte budget", f.size());
        // The size is the archive's claim: room is made as the bytes arrive.
        let mut buf = Vec::with_capacity(f.size().min(1024 * 1024) as usize);
        let read = f.take(limit + 1).read_to_end(&mut buf);
        // Charged whether or not the read succeeds: a member that lies about its size and fails
        // part way must still cost what it made us decompress, or a package of many such members
        // keeps the scanner busy for free.
        self.left = self.left.saturating_sub(buf.len() as u64);
        shared_charge(buf.len() as u64);
        read.with_context(|| format!("reading {name}"))?;
        ensure!(buf.len() as u64 <= limit, "{name}: decompresses past the {limit}-byte budget");
        Ok(buf)
    }

    /// First bytes of member `i` (to sniff OLE2 / zip magic) without decompressing the rest.
    pub fn head(&mut self, ar: &mut ZipArchive<Cursor<&[u8]>>, i: usize) -> Result<Vec<u8>> {
        let f = ar.by_index(i)?;
        let mut buf = Vec::with_capacity(8);
        f.take(8).read_to_end(&mut buf)?;
        self.left = self.left.saturating_sub(buf.len() as u64);
        Ok(buf)
    }

    /// Charges bytes read outside a zip (an OLE stream) to the same budget.
    fn charge(&mut self, n: u64) -> Result<()> {
        ensure!(n <= self.left, "over the {ZIP_BUDGET}-byte read budget");
        self.left -= n;
        Ok(())
    }

    fn left(&self) -> u64 {
        self.left
    }
}

/// Opens a zip after checks a reader has to make before trusting the member list: at most
/// [`MAX_ZIP_ENTRIES`] entries, no two entries with the same part name (case-insensitive) or
/// hidden behind the same name, and no two entries sharing bytes (overlapping-entry zip bombs).
pub(crate) fn open_zip(bytes: &[u8]) -> Result<ZipArchive<Cursor<&[u8]>>> {
    open_zip_as(bytes, true)
}

/// [`open_zip`]; with `office` false, names that differ only in case are two files, as they are on
/// Linux and in Java archives. Office would pick one of them, so there they are refused.
fn open_zip_as(bytes: &[u8], office: bool) -> Result<ZipArchive<Cursor<&[u8]>>> {
    // Every central directory entry starts with this signature, so this bounds the entry count
    // before the zip crate allocates anything per entry.
    let signatures = memchr::memmem::find_iter(bytes, b"PK\x01\x02").count();
    ensure!(signatures <= MAX_ZIP_ENTRIES, "zip has more than {MAX_ZIP_ENTRIES} entries");
    let mut ar = ZipArchive::new(Cursor::new(bytes)).context("reading zip")?;
    ensure!(ar.len() <= MAX_ZIP_ENTRIES, "zip has more than {MAX_ZIP_ENTRIES} entries");
    // The zip crate keeps one entry per exact name; the directory may list more.
    if let Some(n) = central_directory_count(bytes) {
        ensure!(n == ar.len() as u64, "zip directory lists {n} entries but only {} distinct names", ar.len());
        // Tools that read the directory to its end find what the count leaves out.
        ensure!(records_past(bytes, n) != Some(true), "zip directory holds more than it counts: hidden entries overlap the end");
    }
    let mut seen = HashSet::new();
    let mut spans = Vec::with_capacity(ar.len());
    for i in 0..ar.len() {
        let f = ar.by_index_raw(i)?;
        // Every name must decode: the readers below look entries up by name.
        let name = f.name().context("zip entry name cannot be read")?.into_owned();
        ensure!(!office || seen.insert(opc::part_name(&name)), "zip has two entries named {name}");
        let start = f.data_start().context("zip entry has no data offset")?;
        let end = start.checked_add(f.compressed_size()).context("zip entry size overflows")?;
        ensure!(end <= bytes.len() as u64, "zip entry {name} runs past the end of the file");
        spans.push((f.header_start(), end));
    }
    spans.sort_unstable();
    for w in spans.windows(2) {
        ensure!(w[1].0 >= w[0].1, "zip entries overlap");
    }
    Ok(ar)
}

/// Whether another directory record follows the `n` the zip admits to. `None`: the directory is not
/// where the end record says.
fn records_past(b: &[u8], n: u64) -> Option<bool> {
    let from = b.len().saturating_sub(22 + 65_535);
    let end = from + memchr::memmem::rfind(&b[from..], b"PK\x05\x06")?;
    let u32_at = |o: usize| b.get(o..o + 4).map(|v| u32::from_le_bytes([v[0], v[1], v[2], v[3]]) as usize);
    let (mut size, mut offset) = (u32_at(end + 12)?, u32_at(end + 16)?);
    // zip64: a locator just before the end record points at one with 64-bit fields.
    if let Some(loc) = end.checked_sub(20).filter(|&l| b[l..].starts_with(b"PK\x06\x07")) {
        let u64_at = |o: usize| b.get(o..o.checked_add(8)?).and_then(|v| usize::try_from(u64::from_le_bytes(v.try_into().ok()?)).ok());
        let rec = u64_at(loc + 8)?;
        if b.get(rec..).is_some_and(|r| r.starts_with(b"PK\x06\x06")) {
            (size, offset) = (u64_at(rec.checked_add(40)?)?, u64_at(rec.checked_add(48)?)?);
        }
    }
    let record = |o: usize| b.get(o..).is_some_and(|r| r.starts_with(b"PK\x01\x02"));
    // Something may have been put in front of the zip (a self-extractor): offsets are then short.
    let Some(mut at) = [Some(offset), end.checked_sub(size)].into_iter().flatten().find(|&o| record(o)) else {
        return if n == 0 { Some(false) } else { None };
    };
    for _ in 0..n {
        if !record(at) {
            return None;
        }
        let len = |o: usize| b.get(at + o..at + o + 2).map(|v| u16::from_le_bytes([v[0], v[1]]) as usize);
        at += 46 + len(28)? + len(30)? + len(32)?;
    }
    Some(record(at))
}

/// Total entry count from the end-of-central-directory record (zip64 if it says so).
fn central_directory_count(bytes: &[u8]) -> Option<u64> {
    let from = bytes.len().saturating_sub(22 + 65_535);
    let tail = &bytes[from..];
    let p = from + memchr::memmem::rfind(tail, b"PK\x05\x06")?;
    let eocd = bytes.get(p..p + 22)?;
    let n = u16::from_le_bytes([eocd[10], eocd[11]]);
    if n != 0xFFFF {
        return Some(n as u64);
    }
    let loc = bytes.get(p.checked_sub(20)?..p)?;
    if &loc[..4] != b"PK\x06\x07" {
        return Some(n as u64);
    }
    let off = u64::from_le_bytes(loc[8..16].try_into().ok()?) as usize;
    let rec = bytes.get(off..off.checked_add(56)?)?;
    if &rec[..4] != b"PK\x06\x06" {
        return None;
    }
    Some(u64::from_le_bytes(rec[32..40].try_into().ok()?))
}

/// Entry `i`'s name; empty when it cannot be read (open_zip refuses such archives anyway).
pub(crate) fn name_at(ar: &ZipArchive<Cursor<&[u8]>>, i: usize) -> String {
    ar.name_for_index(i).and_then(|r| r.ok()).map(|n| n.into_owned()).unwrap_or_default()
}

/// The `[Content_Types].xml` member, found case-insensitively.
pub(crate) fn content_types_index(ar: &ZipArchive<Cursor<&[u8]>>) -> Option<usize> {
    (0..ar.len()).find(|&i| name_at(ar, i).eq_ignore_ascii_case(CONTENT_TYPES))
}

/// Content type of a VBA project part.
pub(crate) fn is_vba_project_type(ct: &str) -> bool {
    ct == "application/vnd.ms-office.vbaproject"
}

fn zip_vba(bytes: &[u8], f: &mut Facts, budget: &mut Budget, depth: usize) -> Result<()> {
    let mut ar = open_zip(bytes)?;
    let mut meta = Budget::new(META_BUDGET);
    let parts: Vec<String> = (0..ar.len()).map(|i| opc::part_name(&name_at(&ar, i))).collect();
    let present: HashSet<String> = parts.iter().cloned().collect();
    let types = match content_types_index(&ar) {
        Some(i) => {
            let xml = budget.read(&mut ar, i, XML_CAP)?;
            Some(opc::ContentTypes::parse(opc::text(&xml)?, &present)?)
        }
        None => None,
    };
    for (i, part) in parts.iter().enumerate() {
        let ct = types.as_ref().and_then(|t| t.type_of(part));
        if is_macrosheet(part, ct) {
            f.xlm.push(format!("Excel 4.0 macro sheet {part}"));
        }
        if opc::rels_source(part).is_some() || part == "xl/workbook.xml" {
            // Small XML parts, read with their own small budget so they can neither starve the
            // VBA search of the shared one nor be used to keep the scanner decompressing.
            if let Ok(xml) = meta.read(&mut ar, i, META_PART_CAP)
                && let Some(text) = xml_text(&xml) {
                    if part == "xl/workbook.xml" {
                        for n in opc::auto_run_names(&text).unwrap_or_default() {
                            f.xlm.push(format!("defined name {n} (runs a macro on open/close)"));
                        }
                    } else {
                        let _ = opc::relationships(&text, |r| {
                            if r.external && is_loading_rel(&r.kind_name()) && is_remote(&r.target) {
                                f.remote_templates.push(r.target.clone());
                            }
                        });
                    }
                }
        }
        let claimed = part.ends_with("vbaproject.bin") || types.as_ref().and_then(|t| t.type_of(part)).is_some_and(is_vba_project_type);
        // A password-protected member of a plain zip cannot be read, and that alone says nothing
        // about macros (the archive check reports locked programs). Only a member that claims to
        // be a VBA project and cannot be read stays "unreadable".
        if ar.by_index_raw(i).map(|m| m.encrypted()).unwrap_or(false) {
            if claimed {
                f.vba_unreadable = true;
            }
            continue;
        }
        let head = budget.head(&mut ar, i)?;
        let is_ole = head.starts_with(&OLE_MAGIC);
        let is_zip = head.starts_with(ZIP_MAGIC);
        if !(claimed || is_ole || is_zip) {
            continue;
        }
        // Office opens an Office package or a VBA project. In a plain archive (a backup with years of
        // .xls files) running out of room says nothing about macros.
        let unread = |f: &mut Facts| if types.is_some() || claimed { f.vba_unreadable = true } else { f.partly = true };
        if depth >= MAX_NESTING {
            unread(f);
            continue;
        }
        let Ok(inner) = budget.read(&mut ar, i, u64::MAX) else {
            unread(f);
            continue;
        };
        if is_ole {
            if crate::msi::open(&inner).is_none() {
                ole_vba(&inner, f, budget, depth + 1);
            }
        } else if is_zip {
            if zip_vba(&inner, f, budget, depth + 1).is_err() {
                f.vba_unreadable |= names_office_parts(&inner);
            }
        } else {
            // Says it is a VBA project but is not an OLE2 file: unreadable, not absent.
            f.vba_unreadable = true;
        }
    }
    Ok(())
}

/// An XML part as text: UTF-8, or UTF-16 with a byte-order mark (Office reads both, so an
/// attacker can pick UTF-16 to slip past a UTF-8-only reader).
fn xml_text(bytes: &[u8]) -> Option<String> {
    let utf16 = |b: &[u8], le: bool| {
        let units: Vec<u16> = b.as_chunks::<2>().0.iter().map(|c| if le { u16::from_le_bytes(*c) } else { u16::from_be_bytes(*c) }).collect();
        String::from_utf16(&units).ok()
    };
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return utf16(rest, true);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return utf16(rest, false);
    }
    opc::text(bytes).ok().map(str::to_string)
}

/// A SpreadsheetML Excel 4.0 macro sheet part, by content type or by its usual folder.
fn is_macrosheet(part: &str, ct: Option<&str>) -> bool {
    ct.is_some_and(|t| t.to_ascii_lowercase().contains("macrosheet"))
        || part.starts_with("xl/macrosheets/")
        || part.starts_with("xl/intlmacrosheets/")
}

/// External relationship kinds through which Office fetches something when the document opens:
/// a template (remote template injection), a frame or sub-document, or a linked OLE object
/// (CVE-2017-0199, "Follina" CVE-2022-30190).
fn is_loading_rel(kind: &str) -> bool {
    matches!(kind, "attachedtemplate" | "frame" | "subdocument" | "oleobject")
}

/// An address outside this computer's own disks: web, FTP, MHTML wrapping a web address
/// (CVE-2021-40444), or a network share in any spelling (`\\host\share`, `//host/share`,
/// `file://host/share`, `file:////host/share`). Local paths are not remote: `C:\...`,
/// `file:///C:/...`, `file://localhost/C:/...`, and the Windows long-path form `\\?\C:\...`.
pub(crate) fn is_remote(target: &str) -> bool {
    let mut t = target.trim().to_ascii_lowercase().replace('\\', "/");
    while let Some(rest) = t.strip_prefix("mhtml:").or_else(|| t.strip_prefix("ms-word:")) {
        t = rest.trim_start().to_string();
    }
    if ["http://", "https://", "ftp://"].iter().any(|p| t.starts_with(p)) {
        return true;
    }
    let had_file = t.starts_with("file:");
    let rest = t.strip_prefix("file:").unwrap_or(&t);
    let slashes = rest.len() - rest.trim_start_matches('/').len();
    let rest = rest.trim_start_matches('/');
    // `//?/c:/x` (long path) and `//?/unc/host/share` (a share).
    if let Some(after) = rest.strip_prefix("?/").or_else(|| rest.strip_prefix("./")) {
        return after.starts_with("unc/");
    }
    let drive = |s: &str| matches!(s.as_bytes(), [_, b':' | b'|', ..]);
    if drive(rest) {
        return false;
    }
    if had_file {
        // file:x, file:/x and file:///x name this machine; file://host/x names a host (local
        // when it is empty or localhost); four or more slashes are a UNC path (file:////host/x).
        let host = rest.split('/').next().unwrap_or("");
        return match slashes {
            0 | 1 | 3 => false,
            2 => !host.is_empty() && host != "localhost",
            _ => true,
        };
    }
    // Two leading slashes (from `\\` or `//`) and a host: a network share.
    slashes >= 2 && !rest.is_empty()
}

/// True for an OLE2 file whose root holds a VBA project directly (`/VBA/dir`): a bare
/// vbaProject.bin, whatever it is named, as opposed to a document that contains one.
pub(crate) fn is_bare_vba_project(bytes: &[u8]) -> bool {
    let Ok(comp) = cfb::CompoundFile::open(Cursor::new(bytes)) else { return false };
    comp.walk().any(|e| {
        e.is_stream() && e.name().eq_ignore_ascii_case("dir") && e.path().parent().and_then(Path::parent) == Some(Path::new("/"))
    })
}

fn ole_vba(bytes: &[u8], f: &mut Facts, budget: &mut Budget, depth: usize) {
    if ole_vba_inner(bytes, f, budget, depth).is_err() {
        f.vba_unreadable = true;
    }
}

fn ole_vba_inner(bytes: &[u8], f: &mut Facts, budget: &mut Budget, depth: usize) -> Result<()> {
    let mut comp = cfb::CompoundFile::open(Cursor::new(bytes)).context("reading OLE2 file")?;
    let entries: Vec<(PathBuf, bool, u64)> = comp.walk().map(|e| (e.path().to_path_buf(), e.is_stream(), e.len())).collect();
    let name_is = |p: &Path, n: &str| p.file_name().is_some_and(|s| s.to_string_lossy().eq_ignore_ascii_case(n));
    // A VBA storage with a compiled project but no `dir` stream cannot be listed: unreadable.
    for (p, is_stream, _) in &entries {
        if *is_stream && name_is(p, "_VBA_PROJECT") {
            let vba = p.parent().unwrap_or(Path::new("/"));
            if !entries.iter().any(|(q, s, _)| *s && q.parent() == Some(vba) && name_is(q, "dir")) {
                f.vba_unreadable = true;
            }
        }
    }
    let dirs: Vec<PathBuf> = entries.iter().filter(|(p, s, _)| *s && name_is(p, "dir")).map(|(p, _, _)| p.clone()).collect();
    for dir_path in dirs {
        let Some(vba_storage) = dir_path.parent().map(|p| p.to_path_buf()) else { continue };
        let Ok(dir_raw) = read_stream(&mut comp, &dir_path, budget) else {
            f.vba_unreadable = true;
            continue;
        };
        let Ok(dir) = ovba::decompress(&dir_raw) else {
            f.vba_unreadable = true;
            continue;
        };
        let mods = ovba::modules(&dir);
        if mods.is_empty() {
            f.vba_unreadable = true;
        }
        for m in mods {
            let stream = vba_storage.join(&m.stream_name);
            let source = read_stream(&mut comp, &stream, budget)
                .ok()
                .and_then(|raw| raw.get(m.text_offset as usize..).map(|s| s.to_vec()))
                .and_then(|s| ovba::decompress(&s).ok());
            match source {
                Some(src) => f.vba.push(VbaModule { name: m.name, bytes: src.len(), source: ovba::latin1(&src) }),
                None => f.vba_unreadable = true,
            }
        }
    }
    // Excel 4.0 macros in a BIFF8 workbook (the same check the cleaner refuses on). An encrypted
    // or unusual stream cannot be listed; VBA, if any, is still reported above.
    // Any Workbook stream, also one embedded in a Word file's ObjectPool. Read on its own budget,
    // so a large ordinary workbook does not leave too little for the embedded objects below.
    for (p, is_stream, _) in &entries {
        f.document_encrypted |= *is_stream && name_is(p, "EncryptedPackage");
        if *is_stream && name_is(p, "Workbook") {
            let mut own = Budget::new(WORKBOOK_CAP);
            let Ok(data) = read_stream(&mut comp, p, &mut own) else { continue };
            match crate::clean::biff::xlm_macros(&data) {
                Ok(found) => f.xlm.extend(found),
                Err(e) if format!("{e:#}").contains("encrypted") => f.workbook_encrypted = true,
                Err(_) => {}
            }
        }
    }
    // Streams that are whole files themselves (an embedded workbook's Package stream, ...).
    for (p, is_stream, len) in &entries {
        if !*is_stream || *len < 8 {
            continue;
        }
        let mut head = [0u8; 8];
        if comp.open_stream(p).and_then(|mut s| s.read_exact(&mut head)).is_err() {
            f.vba_unreadable = true;
            continue;
        }
        let nested_ole = head == OLE_MAGIC;
        let nested_zip = head.starts_with(ZIP_MAGIC);
        if !(nested_ole || nested_zip) {
            continue;
        }
        if depth >= MAX_NESTING {
            f.vba_unreadable = true;
            continue;
        }
        let Ok(inner) = read_stream(&mut comp, p, budget) else {
            f.vba_unreadable = true;
            continue;
        };
        if nested_ole {
            ole_vba(&inner, f, budget, depth + 1);
        } else if zip_vba(&inner, f, budget, depth + 1).is_err() {
            f.vba_unreadable |= names_office_parts(&inner);
        }
    }
    Ok(())
}

fn read_stream(comp: &mut cfb::CompoundFile<Cursor<&[u8]>>, path: &Path, budget: &mut Budget) -> Result<Vec<u8>> {
    let s = comp.open_stream(path)?;
    let len = s.len();
    if len > budget.left() {
        bail!("stream {} is over the read budget", path.display());
    }
    let mut buf = Vec::new();
    s.take(len).read_to_end(&mut buf)?;
    budget.charge(buf.len() as u64)?;
    Ok(buf)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn a_password_protected_document_is_never_called_checked() {
        let mut c = cfb::CompoundFile::create(std::io::Cursor::new(Vec::new())).unwrap();
        c.create_stream("/EncryptedPackage").unwrap().write_all(&[7u8; 600]).unwrap();
        c.create_stream("/EncryptionInfo").unwrap().write_all(&[1u8; 40]).unwrap();
        let r = crate::scan_named("luong.xlsx", &c.into_inner().into_inner(), None, None);
        assert_eq!(r.not_checked().map(|f| f.rule.as_str()).collect::<Vec<_>>(), ["builtin.document_encrypted"]);
        assert!(!r.should_quarantine() && r.verdict < Some(crate::rules::Severity::Suspicious));
        assert_eq!(crate::scan_named("a.docx", b"plain text", None, None).not_checked().count(), 0);
    }

    #[test]
    fn one_scan_has_one_decompression_budget() {
        let z = zip_of(&[("a.txt", &[b'a'; 1000]), ("b.txt", &[b'b'; 1000])]);
        with_shared_budget(|| {
            SHARED.set(Some(1500));
            let mut r = ZipReader::open(&z, 10).unwrap();
            let got: Vec<bool> = (0..r.entries.len()).map(|i| r.read(i, u64::MAX).is_some()).collect();
            assert_eq!(got, [true, false]);
            assert_eq!(shared_left(), 500);
        });
        assert_eq!(shared_left(), u64::MAX, "cleared after the scan");
    }
    use std::io::{Seek, Write};
    use zip::write::SimpleFileOptions;

    /// A CompressedContainer holding `raw` in one uncompressed chunk (header 0x3FFF).
    fn container(raw: &[u8]) -> Vec<u8> {
        assert!(raw.len() <= 4096);
        let mut v = vec![0x01, 0xFF, 0x3F];
        v.extend_from_slice(raw);
        v
    }

    fn dir_record(id: u16, data: &[u8]) -> Vec<u8> {
        let mut v = id.to_le_bytes().to_vec();
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(data);
        v
    }

    /// Writes `<root>/PROJECT`, `<root>/VBA/dir` and one stream per module into `comp`.
    pub fn write_vba<F: Read + Write + Seek>(comp: &mut cfb::CompoundFile<F>, root: &str, modules: &[(&str, &str)]) {
        let base = PathBuf::from(root);
        if root != "/" {
            comp.create_storage_all(&base).unwrap();
        }
        comp.create_storage(base.join("VBA")).unwrap();
        let mut dir = Vec::new();
        for (name, _) in modules {
            dir.extend(dir_record(0x0019, name.as_bytes()));
            dir.extend(dir_record(0x001A, name.as_bytes()));
            dir.extend(dir_record(0x0031, &0u32.to_le_bytes()));
            dir.extend(dir_record(0x002B, &[]));
        }
        dir.extend(dir_record(0x0010, &[]));
        comp.create_stream(base.join("VBA/dir")).unwrap().write_all(&container(&dir)).unwrap();
        for (name, src) in modules {
            comp.create_stream(base.join("VBA").join(name)).unwrap().write_all(&container(src.as_bytes())).unwrap();
        }
        comp.create_stream(base.join("PROJECT")).unwrap().write_all(b"ID=\"{00000000-0000-0000-0000-000000000000}\"\r\n").unwrap();
    }

    pub const WORM: &str = "Attribute VB_Name = \"Kangatang\"\r\nSub Auto_Open()\r\nApplication.OnSheetActivate = \"x\"\r\nEnd Sub\r\n";

    pub fn vba_project_bin() -> Vec<u8> {
        let mut comp = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
        write_vba(&mut comp, "/", &[("Kangatang", WORM)]);
        comp.flush().unwrap();
        comp.into_inner().into_inner()
    }

    pub fn zip_of(parts: &[(&str, &[u8])]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in parts {
            w.start_file(*name, SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated)).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    #[test]
    fn oversized_relationship_parts_cannot_starve_the_vba_search() {
        // 60 relationship parts of 2 MB of spaces each (tiny when deflated) before the project:
        // 120 MB if read in full. Each is capped at 1 MB on its own 8 MB budget, so the VBA
        // project after them is still found and the scan stays quick.
        let big = vec![b' '; 2 * 1024 * 1024];
        let names: Vec<String> = (0..60).map(|i| format!("word/_rels/p{i}.xml.rels")).collect();
        let bin = vba_project_bin();
        let mut parts: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), big.as_slice())).collect();
        parts.push(("word/vbaProject.bin", &bin));
        let started = std::time::Instant::now();
        let f = facts(&zip_of(&parts));
        assert_eq!(f.vba.len(), 1, "the VBA project after the big parts is still read");
        assert!(!f.vba_unreadable);
        assert!(started.elapsed().as_secs() < 20, "took {:?}", started.elapsed());
    }

    #[test]
    fn finds_vba_in_any_ole_member_whatever_its_name() {
        let bin = vba_project_bin();
        let f = facts(&zip_of(&[("[Content_Types].xml", b"<Types/>"), ("xl/data.bin", &bin)]));
        assert_eq!(f.vba.len(), 1);
        assert_eq!(f.vba[0].name, "Kangatang");
        assert!(is_bare_vba_project(&bin));
    }

    #[test]
    fn claimed_vba_part_that_is_not_ole_is_unreadable() {
        let ct = br#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/xl/x.dat" ContentType="application/vnd.ms-office.vbaProject"/></Types>"#;
        let f = facts(&zip_of(&[("[content_types].xml", ct), ("xl/x.dat", b"\x00\x00not ole at all")]));
        assert!(f.vba_unreadable);
        // Truncated OLE2 file: unreadable.
        let bin = vba_project_bin();
        let f = facts(&zip_of(&[("xl/vbaProject.bin", &bin[..600])]));
        assert!(f.vba_unreadable && f.vba.is_empty());
    }

    #[test]
    fn nested_package_vba_is_found() {
        let inner = zip_of(&[("xl/whatever.bin", &vba_project_bin())]);
        let outer = zip_of(&[("word/embeddings/Book1.xlsm", &inner)]);
        assert_eq!(facts(&outer).vba.len(), 1);
    }

    #[test]
    fn broken_zip_is_unreadable_not_clean() {
        let mut z = zip_of(&[("[Content_Types].xml", b"<a/>")]);
        z.truncate(z.len() - 10);
        assert!(facts(&z).vba_unreadable);
        // A damaged archive that is no Office file says nothing about macros.
        let mut z = zip_of(&[("a.class", b"x")]);
        z.truncate(z.len() - 10);
        assert!(!facts(&z).vba_unreadable);
    }

    #[test]
    fn budget_overrun_is_unreadable() {
        // A deflated member that expands past the budget: reported, never read to the end.
        let mut ole = OLE_MAGIC.to_vec();
        ole.extend_from_slice(&vec![0u8; 3 * 1024 * 1024]);
        let types: &[u8] = br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>"#;
        let z = zip_of(&[("[Content_Types].xml", types), ("xl/a.bin", &ole)]);
        assert!(z.len() < 64 * 1024, "fixture must be small on disk");
        let read = |z: &[u8]| {
            let mut f = Facts::default();
            zip_vba(z, &mut f, &mut Budget::new(1024 * 1024), 0).unwrap();
            (f.vba_unreadable, f.partly)
        };
        assert_eq!(read(&z), (true, false));
        // A backup of old workbooks: not looked at to the end, which accuses nobody.
        assert_eq!(read(&zip_of(&[("2019/thu chi.xls", &ole)])), (false, true));
    }

    #[test]
    fn duplicate_and_overlapping_entries_are_refused() {
        let z = zip_of(&[("[content_types].xml", b"<a/>"), ("[Content_Types].xml", b"<b/>")]);
        assert!(open_zip(&z).is_err());
        assert!(facts(&z).vba_unreadable);
        // Two directory entries pointing at the same local entry.
        let z = zip_of(&[("a.xml", b"<a/>"), ("b.xml", b"<b/>")]);
        let cd: Vec<usize> = memchr::memmem::find_iter(&z, b"PK\x01\x02").collect();
        let mut z2 = z.clone();
        let first_offset = z[cd[0] + 42..cd[0] + 46].to_vec();
        z2[cd[1] + 42..cd[1] + 46].copy_from_slice(&first_offset);
        assert!(open_zip(&z2).is_err());
        // Same exact name twice: the zip crate shows one, the directory lists two.
        let z = zip_of(&[("a.xml", b"<a/>"), ("b.xml", b"<b/>")]);
        let mut z3 = z.clone();
        let name_at = cd[1] + 46;
        z3[name_at] = b'a';
        assert!(open_zip(&z3).is_err());
    }
}
