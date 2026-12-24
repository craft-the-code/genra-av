//! 7z archives: names from the header, and each file's bytes one at a time. Decoding is
//! `sevenz-rust2` (Apache-2.0, pure Rust) under a memory limit; anything it refuses is listed only.

use sevenz_rust2::{Archive, BlockDecoder, Password};
use std::io::{Cursor, Read};

/// Most memory one decoder or the header may ask for. 7-Zip's own "ultra" needs 64 MB.
const MEMORY_KB: usize = 128 * 1024;
/// The method id of 7z's encryption (AES-256 with SHA-256).
const AES: &[u8] = &[0x06, 0xf1, 0x07, 0x01];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub size: u64,
    pub encrypted: bool,
    pub hidden: bool,
}

#[derive(Default)]
pub struct Listing {
    pub entries: Vec<Entry>,
    /// The names themselves are behind the password.
    pub headers_encrypted: bool,
    archive: Option<Archive>,
    /// Index into the archive's own list for each entry (folders are left out).
    files: Vec<usize>,
}

pub fn is_7z(b: &[u8]) -> bool {
    b.starts_with(b"7z\xbc\xaf\x27\x1c")
}

/// The first `max` files.
pub fn list(b: &[u8], max: usize) -> Listing {
    let mut l = Listing::default();
    if !is_7z(b) {
        return l;
    }
    match Archive::read_with_memory_limit(&mut Cursor::new(b), &Password::empty(), MEMORY_KB) {
        Ok(a) => {
            for (i, f) in a.files.iter().enumerate().filter(|(_, f)| !f.is_directory()).take(max) {
                // Windows attributes: 2 is "hidden".
                l.entries.push(Entry { name: f.name().replace('\\', "/"), size: f.size(), encrypted: a.is_file_encrypted(i), hidden: f.windows_attributes() & 2 != 0 });
                l.files.push(i);
            }
            l.archive = Some(a);
        }
        // A locked header names its method in the last few bytes of the file.
        Err(_) => l.headers_encrypted = memchr::memmem::find(&b[b.len().saturating_sub(256)..], AES).is_some(),
    }
    l
}

/// Calls `each` once per entry with its bytes when they can be read: at most `cap` for one file and
/// `budget` for all. `each` returns false to stop.
pub fn read(b: &[u8], l: &Listing, cap: usize, mut budget: usize, mut each: impl FnMut(usize, Option<&[u8]>) -> bool) {
    let Some(a) = &l.archive else { return };
    let mut given = vec![false; l.entries.len()];
    let mut stopped = false;
    let mut source = Cursor::new(b);
    let password = Password::empty();
    for block in 0..a.blocks.len() {
        // Entries of this block, in the order the decoder hands them out.
        let mut mine = l.files.iter().enumerate().filter(|&(_, &f)| a.stream_map.file_block_index.get(f) == Some(&Some(block))).map(|(e, _)| e);
        let first = mine.clone().next();
        if budget == 0 || first.is_none_or(|e| l.entries[e].encrypted) {
            continue;
        }
        let decoder = BlockDecoder::new_with_memory_limit(1, MEMORY_KB, block, a, &password, &mut source);
        // An error ends this block; the next one stands on its own.
        let _ = decoder.for_each_entries(&mut |f: &sevenz_rust2::ArchiveEntry, r: &mut dyn Read| {
            if f.is_directory() {
                return Ok(true);
            }
            let Some(e) = mine.next() else { return Ok(false) };
            let mut data = Vec::new();
            let limit = cap.min(budget);
            let whole = r.take(limit as u64 + 1).read_to_end(&mut data).is_ok() && data.len() <= limit;
            crate::extract::shared_charge(data.len() as u64);
            budget = budget.saturating_sub(data.len());
            given[e] = true;
            stopped = !each(e, whole.then_some(&data[..]));
            // A file over the limit would still have to be decoded to reach the next one.
            Ok(whole && !stopped && budget > 0)
        });
        if stopped {
            return;
        }
    }
    for (e, _) in given.iter().enumerate().filter(|(_, g)| !**g) {
        if !each(e, None) {
            return;
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use sevenz_rust2::{ArchiveEntry, ArchiveWriter};

    /// One archive, solid as 7-Zip makes them: every file in one compressed block.
    pub fn build(files: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut w = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
        for (name, data, hidden) in files {
            let mut e = ArchiveEntry::new_file(name);
            if *hidden {
                e.has_windows_attributes = true;
                e.windows_attributes = 2;
            }
            w.push_archive_entry(e, Some(*data)).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    fn all(b: &[u8], cap: usize) -> Vec<(String, Option<Vec<u8>>)> {
        let l = list(b, 100);
        let mut out = Vec::new();
        read(b, &l, cap, 1 << 24, |i, d| {
            out.push((l.entries[i].name.clone(), d.map(<[u8]>::to_vec)));
            true
        });
        out
    }

    #[test]
    fn lists_and_reads() {
        let b = build(&[("a.txt", b"hello", false), ("x/b.dll", &[7u8; 5000], true)]);
        let l = list(&b, 100);
        assert_eq!((l.entries[1].name.as_str(), l.entries[1].size, l.entries[1].hidden, l.entries[1].encrypted), ("x/b.dll", 5000, true, false));
        assert_eq!(all(&b, 1 << 20), [("a.txt".into(), Some(b"hello".to_vec())), ("x/b.dll".into(), Some(vec![7u8; 5000]))]);
        // Over the limit for one file: named, not read.
        assert!(all(&b, 100).contains(&("x/b.dll".to_string(), None)));
    }

    #[test]
    fn damaged_archives_are_refused_quietly() {
        let good = build(&[("a.txt", b"hello hello hello", false)]);
        for cut in 0..good.len() {
            all(&good[..cut], 1000);
        }
        for i in 0..good.len() {
            let mut b = good.clone();
            b[i] ^= 0xff;
            all(&b, 1000);
        }
    }
}
