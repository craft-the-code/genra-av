//! Cabinet files (.cab, and the ones inside Windows installers): the file list, and each file's
//! bytes one at a time. A folder of a cabinet is one compressed stream holding many files, so it is
//! decoded once, in order, and cut into files on the way; nothing larger than one file is kept.
//! MSZIP and LZX, the two methods Windows' own tools write, and stored data are read; Quantum (a
//! 1990s method) is listed only.

const MAX_FILES: usize = 20_000;
const MAX_NAME: usize = 1024;
/// Uncompressed size of a full data block.
const BLOCK: usize = 32 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    /// Path with `/` between folders.
    pub name: String,
    pub size: usize,
    pub hidden: bool,
    /// Where it starts in its folder's uncompressed data.
    offset: usize,
    folder: usize,
}

#[derive(Debug, Clone, Copy)]
struct Folder {
    first_block: usize,
    blocks: usize,
    method: u16,
}

#[derive(Debug, Default)]
pub struct Listing {
    pub files: Vec<File>,
    folders: Vec<Folder>,
    /// Extra bytes before each data block.
    reserve: usize,
}

pub fn is_cab(b: &[u8]) -> bool {
    b.starts_with(b"MSCF\0\0\0\0")
}

fn u16_at(b: &[u8], o: usize) -> Option<usize> {
    Some(u16::from_le_bytes(b.get(o..o.checked_add(2)?)?.try_into().ok()?) as usize)
}

fn u32_at(b: &[u8], o: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(o..o.checked_add(4)?)?.try_into().ok()?) as usize)
}

/// Bytes up to a zero, and the position after it.
fn c_str(b: &[u8], o: usize) -> Option<(&[u8], usize)> {
    let rest = b.get(o..)?;
    let n = rest.iter().take(MAX_NAME).position(|&c| c == 0)?;
    Some((&rest[..n], o + n + 1))
}

pub fn list(b: &[u8]) -> Listing {
    let mut l = Listing::default();
    if is_cab(b) {
        // A header that ends early keeps what was read before it.
        let _ = read_header(b, &mut l);
    }
    l
}

fn read_header(b: &[u8], l: &mut Listing) -> Option<()> {
    let first_file = u32_at(b, 16)?;
    let (folders, files, flags) = (u16_at(b, 26)?, u16_at(b, 28)?, u16_at(b, 30)?);
    let mut o = 36;
    let mut folder_reserve = 0;
    if flags & 4 != 0 {
        let header_reserve = u16_at(b, o)?;
        folder_reserve = *b.get(o + 2)? as usize;
        l.reserve = *b.get(o + 3)? as usize;
        o += 4 + header_reserve;
    }
    // Names of the cabinet before and after this one, each with its disk's name.
    for flag in [1, 2] {
        if flags & flag != 0 {
            o = c_str(b, c_str(b, o)?.1)?.1;
        }
    }
    for _ in 0..folders {
        l.folders.push(Folder { first_block: u32_at(b, o)?, blocks: u16_at(b, o + 4)?, method: u16_at(b, o + 6)? as u16 });
        o += 8 + folder_reserve;
    }
    let mut o = first_file;
    for _ in 0..files.min(MAX_FILES) {
        let (size, offset, folder, attributes) = (u32_at(b, o)?, u32_at(b, o + 4)?, u16_at(b, o + 8)?, u16_at(b, o + 14)?);
        let (raw, next) = c_str(b, o + 16)?;
        // The names are UTF-8 when flagged, the machine's code page otherwise (ASCII in practice).
        l.files.push(File { name: String::from_utf8_lossy(raw).replace('\\', "/"), size, hidden: attributes & 2 != 0, offset, folder });
        o = next;
    }
    Some(())
}

enum Method {
    Stored,
    MsZip { inflate: flate2::Decompress, history: Vec<u8> },
    Lzx(Box<lzxd::Lzxd>),
}

impl Method {
    fn new(code: u16) -> Option<Method> {
        use lzxd::WindowSize as W;
        Some(match code & 0x0f {
            0 => Method::Stored,
            1 => Method::MsZip { inflate: flate2::Decompress::new(false), history: Vec::new() },
            3 => Method::Lzx(Box::new(lzxd::Lzxd::new(match (code >> 8) & 0x1f {
                15 => W::KB32,
                16 => W::KB64,
                17 => W::KB128,
                18 => W::KB256,
                19 => W::KB512,
                20 => W::MB1,
                21 => W::MB2,
                _ => return None, // cabinets stop at 2 MB
            }))),
            _ => return None,
        })
    }

    /// One data block, appended to `out`.
    fn block(&mut self, data: &[u8], size: usize, out: &mut Vec<u8>) -> Option<()> {
        match self {
            Method::Stored => out.extend_from_slice(data.get(..size)?),
            Method::MsZip { inflate, history } => {
                let data = data.strip_prefix(b"CK")?;
                // Each block is a deflate stream of its own that may refer back into the 32 KB
                // before it: those are given first, as a stored block.
                inflate.reset(false);
                if !history.is_empty() {
                    let n = history.len() as u16; // at most BLOCK
                    let mut stored = vec![0u8];
                    stored.extend_from_slice(&n.to_le_bytes());
                    stored.extend_from_slice(&(!n).to_le_bytes());
                    stored.extend_from_slice(history);
                    let mut seen = Vec::with_capacity(history.len());
                    inflate.decompress_vec(&stored, &mut seen, flate2::FlushDecompress::Sync).ok()?;
                }
                let mut block = Vec::with_capacity(size);
                inflate.decompress_vec(data, &mut block, flate2::FlushDecompress::Finish).ok()?;
                if block.len() != size {
                    return None;
                }
                out.extend_from_slice(&block);
                history.extend_from_slice(&block);
                history.drain(..history.len().saturating_sub(BLOCK));
            }
            Method::Lzx(lzx) => out.extend_from_slice(lzx.decompress_next(data, size).ok()?),
        }
        Some(())
    }
}

/// Most times one folder is decoded again for files that claim bytes already handed out.
const PASSES: usize = 4;

/// Calls `each` once per file, in no particular order, with its bytes when they can be read: at most
/// `cap` for one file and `budget` for all of them. `each` returns false to stop.
pub fn read(b: &[u8], l: &Listing, cap: usize, mut budget: usize, mut each: impl FnMut(usize, Option<&[u8]>) -> bool) {
    for (f, folder) in l.folders.iter().enumerate() {
        let mut files: Vec<usize> = (0..l.files.len()).filter(|&i| l.files[i].folder == f).collect();
        files.sort_by_key(|&i| l.files[i].offset);
        // Files of a real cabinet follow one another. A crafted one can put a script over the same
        // bytes as a harmless text file: what one pass could not reach is read in the next.
        for pass in 1..=PASSES {
            if files.is_empty() {
                break;
            }
            let Some(rest) = read_folder(b, l, folder, &files, cap, &mut budget, pass == PASSES, &mut each) else { return };
            files = rest;
        }
    }
    // Parts of a file continued from another cabinet name folders that are not here.
    for (i, f) in l.files.iter().enumerate() {
        if f.folder >= l.folders.len() && !each(i, None) {
            return;
        }
    }
}

/// One pass over a folder. Returns the files it had to leave for another pass (none on the last,
/// where they are handed over unread), or nothing when `each` said stop.
#[allow(clippy::too_many_arguments)]
fn read_folder(b: &[u8], l: &Listing, folder: &Folder, files: &[usize], cap: usize, budget: &mut usize, last: bool, each: &mut impl FnMut(usize, Option<&[u8]>) -> bool) -> Option<Vec<usize>> {
    let mut method = Method::new(folder.method);
    let mut at = folder.first_block;
    let mut left = folder.blocks;
    let mut again = Vec::new();
    // Uncompressed data from `start` on; what is before belongs to files already handed over.
    let (mut buf, mut start): (Vec<u8>, usize) = (Vec::new(), 0);
    for &i in files {
        let file = &l.files[i];
        if file.offset < start && !last {
            again.push(i);
            continue;
        }
        let end = file.offset.saturating_add(file.size);
        let readable = file.offset >= start && file.size <= cap;
        while readable && method.is_some() && start + buf.len() < end && left > 0 && *budget > 0 {
            let block = (|| {
                let (packed, size) = (u16_at(b, at + 4)?, u16_at(b, at + 6)?);
                let data = b.get(at + 8 + l.reserve..)?.get(..packed)?;
                method.as_mut().filter(|_| size <= BLOCK)?.block(data, size, &mut buf)?;
                Some((8 + l.reserve + packed, size))
            })();
            let Some((step, size)) = block else {
                method = None;
                break;
            };
            at += step;
            left -= 1;
            // A full block's worth whatever its size: each one inflates the 32 KB before it again.
            *budget = budget.saturating_sub(BLOCK);
            crate::extract::shared_charge(size.max(BLOCK) as u64);
            // Drop what lies before this file.
            let skip = file.offset.saturating_sub(start).min(buf.len());
            buf.drain(..skip);
            start += skip;
        }
        let data = file.offset.checked_sub(start).filter(|_| readable).and_then(|o| buf.get(o..o.checked_add(file.size)?));
        let done = data.is_some();
        if !each(i, data) {
            return None;
        }
        if done {
            buf.drain(..end - start);
            start = end;
        }
    }
    Some(again)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn build(files: &[(&str, &[u8])], method: cab::CompressionType) -> Vec<u8> {
        use std::io::Write;
        let mut c = cab::CabinetBuilder::new();
        let folder = c.add_folder(method);
        for (n, _) in files {
            folder.add_file(*n);
        }
        let mut w = c.build(std::io::Cursor::new(Vec::new())).unwrap();
        let mut i = 0;
        while let Some(mut f) = w.next_file().unwrap() {
            f.write_all(files[i].1).unwrap();
            i += 1;
        }
        w.finish().unwrap().into_inner()
    }

    fn all(b: &[u8]) -> Vec<(String, Option<Vec<u8>>)> {
        let l = list(b);
        let mut out = Vec::new();
        read(b, &l, 1 << 20, 1 << 24, |i, d| {
            out.push((l.files[i].name.clone(), d.map(<[u8]>::to_vec)));
            true
        });
        out
    }

    #[test]
    fn files_across_blocks_come_out_whole() {
        // Repeats at 30 KB, so later blocks refer back into earlier ones.
        let long: Vec<u8> = crate::pe::tests::random(30_000, 5).repeat(5);
        let files: &[(&str, &[u8])] = &[("a.txt", b"hello"), ("dir\\b.bin", &long), ("c.txt", b"end")];
        for method in [cab::CompressionType::MsZip, cab::CompressionType::None] {
            let got = all(&build(files, method));
            assert_eq!(got.len(), 3);
            assert_eq!(got[1].0, "dir/b.bin");
            for (g, f) in got.iter().zip(files) {
                assert!(g.1.as_deref() == Some(f.1), "{} {method:?}", f.0);
            }
        }
    }

    #[test]
    fn lzx_blocks() {
        // An LZX stream holding "abc" (the example in the lzxd crate), wrapped as a cabinet.
        let packed = [0x00u8, 0x30, 0x30, 0x00, 0x01, 0, 0, 0, 0x01, 0, 0, 0, 0x01, 0, 0, 0, b'a', b'b', b'c', 0];
        let mut b = build(&[("a.txt", b"abc")], cab::CompressionType::None);
        let l = list(&b);
        let at = l.folders[0].first_block;
        b[at + 4..at + 6].copy_from_slice(&(packed.len() as u16).to_le_bytes());
        b.truncate(at + 8);
        b.extend_from_slice(&packed);
        // The folder's method: LZX with a 64 KB window.
        b[36 + 6..36 + 8].copy_from_slice(&0x1003u16.to_le_bytes());
        assert_eq!(all(&b), [("a.txt".to_string(), Some(b"abc".to_vec()))]);
    }

    #[test]
    fn damage_and_overlaps_cost_nothing() {
        let good = build(&[("a.txt", b"hello"), ("b.txt", b"world")], cab::CompressionType::MsZip);
        for cut in 0..good.len() {
            all(&good[..cut]);
        }
        for i in 0..good.len() {
            let mut b = good.clone();
            b[i] ^= 0xff;
            all(&b);
        }
        // The second file claims the first one's bytes again: read in a second pass, not skipped.
        let mut b = good.clone();
        let second = memchr::memmem::find(&b, b"b.txt").unwrap() - 16;
        b[second + 4..second + 8].copy_from_slice(&0u32.to_le_bytes());
        let got = all(&b);
        assert_eq!(got.iter().filter(|(_, d)| d.is_some()).count(), 2);
    }
}
