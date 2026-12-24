//! Disk images (.iso, .img): the ISO 9660 file tree, Joliet names when present. Windows mounts these
//! with a double click, and since 2022 mail-borne malware ships inside them to dodge the "this file
//! came from the internet" mark. Only listing and slicing: files are stored unencrypted and
//! uncompressed, so each entry is a range of the image that the scanner reads like any other file.

const SECTOR: usize = 2048;
const MAX_ENTRIES: usize = 2_000;
const MAX_DEPTH: usize = 8;
/// Most directory records read, folders included: a crafted image can point thousands of folders
/// at one another's data, each claiming the whole file as its listing.
const MAX_RECORDS: usize = 50_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Path inside the image with `/` between folders, without the `;1` version suffix.
    pub path: String,
    pub offset: usize,
    pub size: usize,
    pub hidden: bool,
}

fn u32_le(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o.checked_add(4)?)?.try_into().ok()?))
}

/// The image starts with the "CD001" volume descriptors at sector 16 (raw images of 2048-byte sectors).
pub fn is_iso(b: &[u8]) -> bool {
    b.get(16 * SECTOR + 1..16 * SECTOR + 6) == Some(b"CD001")
}

/// The root directory record of the primary volume, or of the Joliet one when there is one
/// (its names are UCS-2, the primary's are 8.3 upper case).
fn root(b: &[u8]) -> Option<(usize, usize, bool)> {
    let mut primary = None;
    let mut joliet = None;
    for s in 16..64 {
        let d = s * SECTOR;
        let Some(head) = b.get(d..d + 7) else { break };
        if &head[1..6] != b"CD001" {
            break;
        }
        let rec = d + 156;
        let extent = u32_le(b, rec + 2)? as usize;
        let len = u32_le(b, rec + 10)? as usize;
        match head[0] {
            1 if primary.is_none() => primary = Some((extent, len, false)),
            2 if matches!(b.get(d + 88..d + 91), Some(b"%/@") | Some(b"%/C") | Some(b"%/E")) => joliet = Some((extent, len, true)),
            255 => break,
            _ => {}
        }
    }
    joliet.or(primary)
}

fn name(raw: &[u8], joliet: bool) -> String {
    let s = if joliet {
        let units: Vec<u16> = raw.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(raw).into_owned()
    };
    let s = s.split(';').next().unwrap_or("").to_string();
    s.strip_suffix('.').map(str::to_string).unwrap_or(s)
}

/// The files, and whether that is all of them. An image can carry a second file tree in the UDF
/// format, which Windows prefers and this reader does not know: never "all" then.
pub fn list(b: &[u8]) -> (Vec<Entry>, bool) {
    let mut out = Vec::new();
    let udf = (16..64).any(|s| matches!(b.get(s * SECTOR + 1..s * SECTOR + 6), Some(b"NSR02" | b"NSR03")));
    let Some((extent, len, joliet)) = root(b) else { return (out, false) };
    let mut stack = vec![(extent, len, String::new(), 0usize)];
    let mut seen = std::collections::HashSet::new();
    let mut records = 0usize;
    let mut deeper = false;
    while let Some((extent, len, prefix, depth)) = stack.pop() {
        // A directory that points back at one already read would loop forever.
        if depth > MAX_DEPTH {
            deeper = true;
            continue;
        }
        if !seen.insert(extent) {
            continue;
        }
        let Some(start) = extent.checked_mul(SECTOR) else { continue };
        let end = start.saturating_add(len).min(b.len());
        let mut o = start;
        while o < end && out.len() < MAX_ENTRIES && records < MAX_RECORDS {
            records += 1;
            let rl = b[o] as usize;
            if rl == 0 {
                // Records never cross a sector: the rest of this one is padding.
                o = (o / SECTOR + 1) * SECTOR;
                continue;
            }
            let Some(rec) = b.get(o..o + rl) else { break };
            o += rl;
            if rl < 34 {
                continue;
            }
            let nl = rec[32] as usize;
            let Some(raw) = rec.get(33..33 + nl) else { continue };
            if raw == [0] || raw == [1] {
                continue; // "." and ".."
            }
            let (Some(ext), Some(size)) = (u32_le(rec, 2), u32_le(rec, 10)) else { continue };
            let flags = rec[25];
            let path = format!("{prefix}{}", name(raw, joliet));
            if flags & 0x02 != 0 {
                stack.push((ext as usize, size as usize, format!("{path}/"), depth + 1));
            } else if let Some(offset) = (ext as usize).checked_mul(SECTOR).filter(|&off| off <= b.len()) {
                let size = (size as usize).min(b.len() - offset);
                out.push(Entry { path, offset, size, hidden: flags & 0x01 != 0 });
            }
        }
    }
    let whole = !udf && !deeper && out.len() < MAX_ENTRIES && records < MAX_RECORDS;
    (out, whole)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn record(extent: u32, size: u32, flags: u8, name: &[u8]) -> Vec<u8> {
        let mut r = vec![0u8; 33];
        r[2..6].copy_from_slice(&extent.to_le_bytes());
        r[10..14].copy_from_slice(&size.to_le_bytes());
        r[25] = flags;
        r[32] = name.len() as u8;
        r.extend_from_slice(name);
        if r.len() % 2 == 1 {
            r.push(0);
        }
        r[0] = r.len() as u8;
        r
    }

    /// An image with a root folder holding `files` (name, bytes, hidden) and one subfolder `DOCS` with `inner`.
    pub fn image(files: &[(&str, &[u8], bool)], inner: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = vec![0u8; 20 * SECTOR];
        let root_at = 18u32;
        let sub_at = 19u32;
        let pvd = 16 * SECTOR;
        b[pvd] = 1;
        b[pvd + 1..pvd + 6].copy_from_slice(b"CD001");
        let r = record(root_at, SECTOR as u32, 0x02, &[0]);
        b[pvd + 156..pvd + 156 + r.len()].copy_from_slice(&r);
        b[17 * SECTOR] = 255;
        b[17 * SECTOR + 1..17 * SECTOR + 6].copy_from_slice(b"CD001");
        let mut next = 20u32;
        let mut put_dir = |b: &mut Vec<u8>, at: u32, entries: Vec<(String, Vec<u8>, u8)>| {
            let mut d = record(at, SECTOR as u32, 0x02, &[0]);
            d.extend(record(root_at, SECTOR as u32, 0x02, &[1]));
            for (name, data, flags) in entries {
                if flags & 0x02 != 0 {
                    d.extend(record(sub_at, SECTOR as u32, flags, name.as_bytes()));
                    continue;
                }
                let ext = next;
                next += (data.len().div_ceil(SECTOR)).max(1) as u32;
                b.resize((next as usize) * SECTOR, 0);
                b[ext as usize * SECTOR..ext as usize * SECTOR + data.len()].copy_from_slice(&data);
                d.extend(record(ext, data.len() as u32, flags, format!("{name};1").as_bytes()));
            }
            b[at as usize * SECTOR..at as usize * SECTOR + d.len()].copy_from_slice(&d);
        };
        let mut top: Vec<(String, Vec<u8>, u8)> = files.iter().map(|(n, d, h)| (n.to_string(), d.to_vec(), u8::from(*h))).collect();
        top.push(("DOCS".into(), vec![], 0x02));
        put_dir(&mut b, root_at, top);
        put_dir(&mut b, sub_at, inner.iter().map(|(n, d)| (n.to_string(), d.to_vec(), 0)).collect());
        b
    }

    #[test]
    fn lists_files_folders_and_hidden_flags() {
        let b = image(&[("INVOICE.LNK", b"L\0\0\0", false), ("PAYLOAD.DLL", b"MZ..", true)], &[("README.TXT", b"hello")]);
        assert!(is_iso(&b));
        let l = list(&b).0;
        let names: Vec<(&str, bool)> = l.iter().map(|e| (e.path.as_str(), e.hidden)).collect();
        assert_eq!(names, [("INVOICE.LNK", false), ("PAYLOAD.DLL", true), ("DOCS/README.TXT", false)]);
        let readme = &l[2];
        assert_eq!(&b[readme.offset..readme.offset + readme.size], b"hello");
    }

    #[test]
    fn folders_that_list_each_other_end_quickly() {
        // Every sector is a listing full of folders, each pointing at another sector and claiming
        // the rest of the image: without a cap on records this never ends.
        let sectors = 4000usize;
        let mut b = image(&[], &[]);
        b.resize(sectors * SECTOR, 0);
        let mut next = 18u32;
        for s in 18..sectors {
            for r in 0..50 {
                next = 18 + (next * 31 + 7) % (sectors as u32 - 18);
                let d = record(next, u32::MAX, 0x02, b"AAAAA");
                let at = s * SECTOR + r * d.len();
                b[at..at + d.len()].copy_from_slice(&d);
            }
        }
        let t = std::time::Instant::now();
        assert!(list(&b).0.is_empty());
        assert!(t.elapsed().as_secs() < 5, "{:?}", t.elapsed());
    }

    #[test]
    fn broken_images_list_what_they_can() {
        let good = image(&[("A.EXE", b"MZ", false)], &[]);
        for cut in (0..good.len()).step_by(97) {
            let _ = list(&good[..cut]).0;
        }
        for i in (16 * SECTOR..good.len()).step_by(13) {
            let mut b = good.clone();
            b[i] ^= 0xA5;
            let _ = list(&b).0;
        }
        assert!(list(b"not an image").0.is_empty());
    }
}
