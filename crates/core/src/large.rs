//! Programs too large to read whole. Antivirus skips very large files, so malware makes itself one:
//! a few hundred kilobytes of code followed by hundreds of megabytes of zeros. Those are told apart
//! from real large installers by looking at evenly spaced pieces, a few hundred reads whatever the
//! size, and only a padded one is then read properly, without its padding.

use crate::reputation::Reputation;
use crate::rules::{Pack, Severity};
use crate::{Finding, Report, pe, programs};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Quarantine holds a file in memory while it moves it, so a threat must not be larger than an old
/// office computer can take.
const MAX: u64 = 1024 * 1024 * 1024;
const PIECES: u64 = 256;
const PIECE: usize = 4096;
/// Most of the real content read once the file is known to be padded.
const CONTENT: usize = 32 * 1024 * 1024;

/// File types worth the look: the ones a double click runs.
pub fn worth_a_look(path: &Path, size: u64) -> bool {
    size <= MAX && path.extension().and_then(|e| e.to_str()).is_some_and(|e| ["exe", "scr", "com", "pif", "cpl", "dll"].contains(&e.to_ascii_lowercase().as_str()))
}

/// A report when the program is mostly padding; `None` for every other file, which stays unchecked
/// ("too large"), never "clean".
pub fn scan(path: &Path, pack: Option<&Pack>, reputation: Option<&Reputation>) -> Option<Report> {
    let mut f = File::open(path).ok()?;
    let size = f.metadata().ok()?.len();
    let mut head = vec![0u8; 64 * 1024];
    f.read_exact(&mut head).ok()?;
    if !pe::is_pe(&head) {
        return None;
    }
    let mut piece = [0u8; PIECE];
    let mut filler = 0;
    for i in 0..PIECES {
        f.seek(SeekFrom::Start(size / PIECES * i)).ok()?;
        f.read_exact(&mut piece).ok()?;
        filler += u64::from(piece.iter().all(|c| *c == piece[0]));
    }
    // The same share the check on smaller files asks for.
    if filler * 10 < PIECES * 7 {
        return None;
    }
    // What is left once the padding at the end is off, and the hash of the file as it is.
    f.seek(SeekFrom::Start(0)).ok()?;
    let mut content = Vec::new();
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
        let room = CONTENT.saturating_sub(content.len()).min(n);
        content.extend_from_slice(&buf[..room]);
    }
    let end = content.iter().rposition(|&c| c != 0).map_or(0, |p| p + 1);
    content.truncate(end);
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let mut report = crate::scan_named(&name, &content, pack, reputation);
    report.sha256 = hex::encode(hash.finalize());
    // Cut short, any signature looks like another file's: that would be this reader's doing.
    report.findings.retain(|f| f.rule != "builtin.program_signature_altered" && f.rule != "builtin.program_padded");
    report.findings.push(programs::padded());
    if let Some(hit) = reputation.and_then(|r| r.lookup(&report.sha256)) {
        report.findings.push(Finding::known_hash(hit));
    }
    // On the allow list as it is on disk.
    if pack.is_some_and(|p| p.allow_sha256.iter().any(|h| h.eq_ignore_ascii_case(&report.sha256))) {
        report.findings.clear();
        report.allowed = true;
    }
    report.verdict = report.findings.iter().map(|f| f.severity).max();
    debug_assert!(report.allowed || report.verdict >= Some(Severity::Suspicious));
    Some(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padded_programs_are_told_from_large_ones() {
        let dir = std::env::temp_dir().join(format!("genra-large-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let program = pe::tests::build(&[(".text", 0x6000_0020, vec![0x90; 200_000])], &[], false);
        // Sparse: 300 MB on paper, a few hundred kilobytes on disk.
        let padded = dir.join("Hoa don.exe");
        std::fs::write(&padded, &program).unwrap();
        File::options().write(true).open(&padded).unwrap().set_len(300 * 1024 * 1024).unwrap();
        assert!(worth_a_look(&padded, 300 * 1024 * 1024) && !worth_a_look(Path::new("a.iso"), 1));
        let r = scan(&padded, None, None).unwrap();
        let rules: Vec<_> = r.findings.iter().map(|f| f.rule.as_str()).collect();
        assert_eq!(rules, ["builtin.program_named_like_paperwork", "builtin.program_padded"]);
        assert_eq!(r.sha256.len(), 64);
        // A real installer of a few megabytes stands for a large one: its bytes are not padding.
        let real = dir.join("setup.exe");
        std::fs::write(&real, [program, pe::tests::random(3_000_000, 5)].concat()).unwrap();
        assert!(scan(&real, None, None).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
