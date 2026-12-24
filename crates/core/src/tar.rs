//! gzip and tar: one compressed file, and a list of files one after another. Windows 11 opens both
//! with a double click, and mail lures use them because scanners often do not.

use std::io::Read;

const BLOCK: usize = 512;
const MAX_ENTRIES: usize = 2_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub offset: usize,
    pub size: usize,
}

pub fn is_gzip(b: &[u8]) -> bool {
    b.starts_with(&[0x1f, 0x8b, 0x08])
}

/// The name in a gzip header, when it has one.
pub fn gzip_name(b: &[u8]) -> Option<String> {
    let d = flate2::read::GzDecoder::new(b);
    d.header()?.filename().map(|n| String::from_utf8_lossy(n).into_owned())
}

/// The file inside a gzip, at most `cap` bytes of it, and whether that is all of it.
pub fn gunzip(b: &[u8], cap: usize) -> Option<(Vec<u8>, bool)> {
    let mut out = Vec::new();
    let read = flate2::read::MultiGzDecoder::new(b).take(cap as u64).read_to_end(&mut out);
    crate::extract::shared_charge(out.len() as u64);
    // A cut-off or oversized stream: what came out is still worth reading.
    let whole = read.is_ok() && out.len() < cap;
    (read.is_ok() || !out.is_empty()).then_some((out, whole))
}

/// The header checksum is right, so this is a tar whatever it is called.
pub fn is_tar(b: &[u8]) -> bool {
    b.get(..BLOCK).is_some_and(|h| octal(&h[148..156]) == Some(h.iter().enumerate().map(|(i, &c)| if (148..156).contains(&i) { 32 } else { u64::from(c) }).sum()))
}

fn octal(b: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(b).ok()?.trim_matches(['\0', ' ']);
    u64::from_str_radix(s, 8).ok()
}

/// A size field: octal, or a plain big-endian number when its top bit is set.
fn size(b: &[u8]) -> Option<usize> {
    if b[0] & 0x80 == 0 {
        return octal(b).and_then(|s| usize::try_from(s).ok());
    }
    b[1..].iter().try_fold(usize::from(b[0] & 0x7f), |v, &c| v.checked_mul(256)?.checked_add(usize::from(c)))
}

/// One value of a pax header ("31 path=Hoa don.js\n").
fn pax(b: &[u8], key: &str) -> Option<String> {
    let text = String::from_utf8_lossy(&b[..b.len().min(64 * 1024)]);
    text.split('\n').filter_map(|l| l.split_once(' ')?.1.split_once('=')).rfind(|(k, _)| *k == key).map(|(_, v)| v.to_string())
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b.split(|&c| c == 0).next().unwrap_or(b)).into_owned()
}

/// The files, and whether the listing reached the end of the archive.
pub fn list(b: &[u8]) -> (Vec<Entry>, bool) {
    let mut out = Vec::new();
    let mut o = 0usize;
    // GNU long names come as an entry of their own before the file they belong to.
    let (mut long, mut long_size): (Option<String>, Option<usize>) = (None, None);
    while out.len() < MAX_ENTRIES && b.get(o..).is_some_and(is_tar) {
        let h = &b[o..o + BLOCK];
        let Some(size) = size(&h[124..136]).map(|s| if matches!(h[156], b'L' | b'K' | b'x' | b'g') { s } else { long_size.take().unwrap_or(s) }) else { break };
        let at = o + BLOCK;
        let Some(end) = at.checked_add(size).filter(|&e| e <= b.len()) else { break };
        match h[156] {
            b'L' => long = Some(text(&b[at..end])),
            b'x' => {
                long = pax(&b[at..end], "path").or(long);
                long_size = pax(&b[at..end], "size").and_then(|s| s.parse().ok());
            }
            // Links, devices and folders hold nothing. Everything else is unpacked as a file, types no
            // standard names included.
            b'1'..=b'6' | b'K' | b'g' | b'D' | b'V' => {}
            _ => {
                let short = if &h[257..262] == b"ustar" && h[345] != 0 { format!("{}/{}", text(&h[345..500]), text(&h[..100])) } else { text(&h[..100]) };
                out.push(Entry { name: long.take().unwrap_or(short), offset: at, size });
            }
        }
        o = end.next_multiple_of(BLOCK);
    }
    // Two zero blocks end an archive.
    let complete = out.len() < MAX_ENTRIES && b.get(o..).is_none_or(|r| r.iter().take(BLOCK).all(|&c| c == 0));
    (out, complete)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn build(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, data) in files {
            let mut h = [0u8; BLOCK];
            h[..name.len()].copy_from_slice(name.as_bytes());
            h[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes());
            h[156] = b'0';
            h[148..156].copy_from_slice(b"        ");
            let sum: u32 = h.iter().map(|&c| u32::from(c)).sum();
            h[148..154].copy_from_slice(format!("{sum:06o}").as_bytes());
            h[154] = 0;
            out.extend_from_slice(&h);
            out.extend_from_slice(data);
            out.resize(out.len().next_multiple_of(BLOCK), 0);
        }
        out.resize(out.len() + 2 * BLOCK, 0);
        out
    }

    pub fn gzip(b: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(b).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn lists_files_and_survives_damage() {
        let t = build(&[("a/b.txt", b"hello"), ("c.js", &[b'x'; 600])]);
        let (l, complete) = list(&t);
        assert!(complete && !list(&t[..514]).1);
        assert_eq!(l.len(), 2);
        assert_eq!((l[0].name.as_str(), &t[l[0].offset..l[0].offset + l[0].size]), ("a/b.txt", &b"hello"[..]));
        assert_eq!(l[1].size, 600);
        assert!(!is_tar(b"PK\x03\x04") && list(&[0; 2048]).0.is_empty());
        for cut in 0..t.len() {
            list(&t[..cut]);
        }
        assert_eq!(gunzip(&gzip(b"abc"), 10).unwrap(), (b"abc".to_vec(), true));
        let (cut, whole) = gunzip(&gzip(&[0; 5000]), 10).unwrap();
        assert!(cut.len() == 10 && !whole);
        let z = gzip(&crate::pe::tests::random(5000, 3));
        assert!(!gunzip(&z[..z.len() - 500], 1 << 20).unwrap().1);
        assert!(gunzip(b"\x1f\x8b\x08junk", 10).is_none());
    }
}
