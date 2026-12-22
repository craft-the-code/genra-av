//! RAR archives (versions 4 and 5): the list of files from the block headers, and the bytes of
//! entries stored without compression. RAR's compression is proprietary (its free decoder's licence
//! is not open source), so compressed entries are judged by their names only: a program dressed as
//! a document, a lone script, a locked program.

const MAX_ENTRIES: usize = 2_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub size: u64,
    pub encrypted: bool,
    pub dir: bool,
    /// Offset and length of the data when it is stored uncompressed and inside the file.
    pub stored: Option<(usize, usize)>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Listing {
    pub entries: Vec<Entry>,
    /// The headers themselves are encrypted: not even the names can be read without the password.
    pub headers_encrypted: bool,
}

const RAR4: &[u8] = b"Rar!\x1a\x07\x00";
const RAR5: &[u8] = b"Rar!\x1a\x07\x01\x00";

pub fn is_rar(b: &[u8]) -> bool {
    b.starts_with(RAR4) || b.starts_with(RAR5)
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o.checked_add(4)?)?.try_into().ok()?))
}

/// RAR5's variable-length integer: 7 bits per byte, high bit means more follow.
fn vint(b: &[u8], o: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for shift in (0..70).step_by(7) {
        let byte = *b.get(*o)?;
        *o += 1;
        if shift >= 64 {
            return None;
        }
        v |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

pub fn list(b: &[u8]) -> Listing {
    if b.starts_with(RAR5) {
        list5(b)
    } else if b.starts_with(RAR4) {
        list4(b)
    } else {
        Listing::default()
    }
}

/// Whether a file header's extra area (records of size, type, data) has the encryption record, type 1.
fn has_encryption_record(extra: &[u8]) -> bool {
    let mut o = 0;
    while let Some(size) = vint(extra, &mut o) {
        let start = o;
        match vint(extra, &mut o) {
            Some(1) => return true,
            Some(_) if size > 0 => {}
            _ => return false,
        }
        let Some(next) = start.checked_add(size as usize) else { return false };
        o = next;
    }
    false
}

fn list5(b: &[u8]) -> Listing {
    let mut out = Listing::default();
    let mut o = RAR5.len();
    while out.entries.len() < MAX_ENTRIES {
        let start = o;
        let Some(_crc) = u32_at(b, o) else { break };
        o += 4;
        let Some(size) = vint(b, &mut o) else { break };
        let body = o;
        let Some(end) = body.checked_add(size as usize).filter(|&e| e <= b.len() && size > 0) else { break };
        let Some(kind) = vint(b, &mut o) else { break };
        let Some(flags) = vint(b, &mut o) else { break };
        let extra = if flags & 0x01 != 0 { vint(b, &mut o) } else { Some(0) };
        let data = if flags & 0x02 != 0 { vint(b, &mut o) } else { Some(0) };
        let (Some(extra), Some(data)) = (extra, data) else { break };
        match kind {
            2 => {
                // File header.
                let (Some(file_flags), Some(unpacked), Some(_attr)) = (vint(b, &mut o), vint(b, &mut o), vint(b, &mut o)) else { break };
                if file_flags & 0x02 != 0 {
                    o += 4; // mtime
                }
                if file_flags & 0x04 != 0 {
                    o += 4; // CRC32
                }
                let (Some(comp), Some(_os), Some(nl)) = (vint(b, &mut o), vint(b, &mut o), vint(b, &mut o)) else { break };
                let Some(name) = o.checked_add(nl as usize).and_then(|e| b.get(o..e)) else { break };
                let name = String::from_utf8_lossy(name).into_owned();
                // An extra-area record of type 1 is file encryption.
                let extra_start = end.saturating_sub(extra as usize).max(body);
                let encrypted = has_encryption_record(&b[extra_start..end]);
                let method = (comp >> 7) & 0x07;
                let stored = (method == 0 && !encrypted && data == unpacked)
                    .then_some((end, data as usize))
                    .filter(|&(s, l)| s.checked_add(l).is_some_and(|e| e <= b.len()));
                out.entries.push(Entry { name, size: unpacked, encrypted, dir: file_flags & 0x01 != 0, stored });
            }
            4 => {
                out.headers_encrypted = true;
                break;
            }
            5 => break,
            _ => {}
        }
        let Some(next) = end.checked_add(data as usize) else { break };
        if next <= start {
            break;
        }
        o = next;
    }
    out
}

fn list4(b: &[u8]) -> Listing {
    let mut out = Listing::default();
    let mut o = RAR4.len();
    while out.entries.len() < MAX_ENTRIES {
        let (Some(kind), Some(flags), Some(size)) = (b.get(o + 2).copied(), u16_at(b, o + 3), u16_at(b, o + 5)) else { break };
        let size = size as usize;
        if size < 7 {
            break;
        }
        let add = if flags & 0x8000 != 0 { u32_at(b, o + 7).unwrap_or(0) as usize } else { 0 };
        match kind {
            0x73 => {
                if flags & 0x0080 != 0 {
                    out.headers_encrypted = true;
                    break;
                }
            }
            0x74 => {
                let h = o + 7;
                let (Some(packed), Some(unpacked), Some(method), Some(nl), Some(attr)) =
                    (u32_at(b, h), u32_at(b, h + 4), b.get(h + 18).copied(), u16_at(b, h + 19), u32_at(b, h + 21))
                else {
                    break;
                };
                let mut name_at = h + 25;
                let (mut packed, mut unpacked) = (packed as u64, unpacked as u64);
                if flags & 0x0100 != 0 {
                    packed |= u64::from(u32_at(b, name_at).unwrap_or(0)) << 32;
                    unpacked |= u64::from(u32_at(b, name_at + 4).unwrap_or(0)) << 32;
                    name_at += 8;
                }
                let Some(raw) = b.get(name_at..name_at + nl as usize) else { break };
                // Unicode names follow the ASCII one after a zero byte; the ASCII part is enough here.
                let raw = raw.split(|&c| c == 0).next().unwrap_or(raw);
                let name = String::from_utf8_lossy(raw).replace('\\', "/");
                let encrypted = flags & 0x0004 != 0;
                let data_at = o + size;
                let stored = (method == 0x30 && !encrypted && packed == unpacked)
                    .then_some((data_at, packed as usize))
                    .filter(|&(s, l)| s.checked_add(l).is_some_and(|e| e <= b.len()));
                out.entries.push(Entry { name, size: unpacked, encrypted, dir: (flags & 0x00e0) == 0x00e0 || attr & 0x10 != 0, stored });
                let Some(next) = o.checked_add(size).and_then(|n| n.checked_add(packed as usize)) else { break };
                o = next;
                continue;
            }
            0x7b => break,
            _ => {}
        }
        let Some(next) = o.checked_add(size).and_then(|n| n.checked_add(add)) else { break };
        o = next;
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn v(mut x: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let b = (x & 0x7f) as u8;
            x >>= 7;
            if x == 0 {
                out.push(b);
                return out;
            }
            out.push(b | 0x80);
        }
    }

    fn block5(kind: u64, flags: u64, extra: &[u8], data: &[u8], body: &[u8]) -> Vec<u8> {
        let mut h = v(kind);
        h.extend(v(flags | if extra.is_empty() { 0 } else { 1 } | if data.is_empty() { 0 } else { 2 }));
        if !extra.is_empty() {
            h.extend(v(extra.len() as u64));
        }
        if !data.is_empty() {
            h.extend(v(data.len() as u64));
        }
        h.extend_from_slice(body);
        h.extend_from_slice(extra);
        let mut b = vec![0, 0, 0, 0];
        b.extend(v(h.len() as u64));
        b.extend(h);
        b.extend_from_slice(data);
        b
    }

    /// A RAR5 archive of stored files (name, bytes, encrypted).
    pub fn rar5(files: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut b = RAR5.to_vec();
        b.extend(block5(1, 0, &[], &[], &v(0)));
        for (name, data, enc) in files {
            let mut body = v(0); // file flags
            body.extend(v(data.len() as u64));
            body.extend(v(0x20)); // attributes
            body.extend(v(0)); // compression: version 0, method 0 (store)
            body.extend(v(0)); // Windows
            body.extend(v(name.len() as u64));
            body.extend_from_slice(name.as_bytes());
            // A time record first, as WinRAR writes it, then the encryption record.
            let extra = if *enc { [v(2), v(3), v(0), v(2), v(1), v(0)].concat() } else { Vec::new() };
            b.extend(block5(2, 0, &extra, data, &body));
        }
        b.extend(block5(5, 0, &[], &[], &v(0)));
        b
    }

    /// A RAR4 archive of stored files.
    pub fn rar4(files: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut b = RAR4.to_vec();
        b.extend_from_slice(&[0, 0, 0x73, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0]);
        for (name, data, enc) in files {
            let size = 7 + 25 + name.len();
            let flags: u16 = 0x8000 | if *enc { 0x0004 } else { 0 };
            let mut h = vec![0, 0, 0x74];
            h.extend_from_slice(&flags.to_le_bytes());
            h.extend_from_slice(&(size as u16).to_le_bytes());
            h.extend_from_slice(&(data.len() as u32).to_le_bytes());
            h.extend_from_slice(&(data.len() as u32).to_le_bytes());
            h.push(2);
            h.extend_from_slice(&[0; 8]);
            h.push(29);
            h.push(0x30);
            h.extend_from_slice(&(name.len() as u16).to_le_bytes());
            h.extend_from_slice(&0x20u32.to_le_bytes());
            h.extend_from_slice(name.as_bytes());
            b.extend(h);
            b.extend_from_slice(data);
        }
        b.extend_from_slice(&[0, 0, 0x7b, 0, 0x40, 7, 0]);
        b
    }

    #[test]
    fn lists_both_versions_with_stored_data() {
        for (b, label) in [(rar5(&[("PO-1123.pdf.exe", b"MZ", false), ("docs/readme.txt", b"hi", false)]), "5"), (rar4(&[("PO-1123.pdf.exe", b"MZ", false), ("docs\\readme.txt", b"hi", false)]), "4")] {
            let l = list(&b);
            assert!(!l.headers_encrypted, "{label}");
            let names: Vec<&str> = l.entries.iter().map(|e| e.name.as_str()).collect();
            assert_eq!(names, ["PO-1123.pdf.exe", "docs/readme.txt"], "{label}");
            let (at, n) = l.entries[0].stored.unwrap();
            assert_eq!(&b[at..at + n], b"MZ", "{label}");
        }
    }

    #[test]
    fn encrypted_entries_have_no_data() {
        for b in [rar5(&[("a.exe", b"xx", true)]), rar4(&[("a.exe", b"xx", true)])] {
            let e = &list(&b).entries[0];
            assert!(e.encrypted && e.stored.is_none());
        }
    }

    #[test]
    fn broken_archives_list_what_they_can() {
        let good = rar5(&[("a.exe", b"MZ", false), ("b.js", b"x", false)]);
        for cut in 0..good.len() {
            let _ = list(&good[..cut]);
        }
        for i in 8..good.len() {
            let mut b = good.clone();
            b[i] ^= 0xff;
            let _ = list(&b);
        }
        let good4 = rar4(&[("a.exe", b"MZ", false)]);
        for i in 7..good4.len() {
            let mut b = good4.clone();
            b[i] = b[i].wrapping_add(0x80);
            let _ = list(&b);
        }
    }
}
