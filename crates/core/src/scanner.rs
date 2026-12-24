//! The quick scan: walk the places threats arrive, read only files that can carry code, skip
//! files already checked (same path, size and modified time), and collect what needs action.

use crate::reputation::Reputation;
use crate::rules::{Pack, Severity};
use crate::{targets, Report};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, mpsc};
use std::time::UNIX_EPOCH;

/// Files bigger than this are not read by the quick scan (installers and disk images are hashed
/// by the guard when they arrive instead).
pub const MAX_FILE: u64 = 100 * 1024 * 1024;
const MAX_DEPTH: usize = 6;

/// What the scan cache remembers about one file. A file is skipped only when its size and
/// modified time (to the nanosecond) are unchanged *and* it was checked with the same rules
/// and engine; a change to the hash lists alone is checked from the stored SHA-256, without
/// reading the file again.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    size: u64,
    mtime_secs: u64,
    mtime_nanos: u32,
    verdict: Option<Severity>,
    /// A part of it could not be looked at: said again at every scan, not only the first.
    #[serde(default)]
    partly: bool,
    sha256: String,
    rules: String,
    hashes: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Cache {
    /// Bumped when the entry layout changes; an old cache is dropped, not misread.
    #[serde(default)]
    format: u32,
    entries: HashMap<String, Entry>,
}

const CACHE_FORMAT: u32 = 2;

impl Cache {
    pub fn load(path: &Path) -> Cache {
        std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Cache>(&b).ok())
            .filter(|c| c.format == CACHE_FORMAT)
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let out = Cache { format: CACHE_FORMAT, entries: self.entries.clone() };
        std::fs::write(path, serde_json::to_vec(&out).unwrap_or_default())
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[derive(Debug, Serialize)]
pub struct Hit {
    pub path: PathBuf,
    pub report: Report,
}

/// Something a walk met and could not check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Unchecked {
    pub path: PathBuf,
    /// `folder` (could not be listed), `unreadable`, `too_large`, `timeout` or `partly`.
    pub why: &'static str,
}

/// How many unchecked files a summary names; the rest are only counted.
pub const MAX_UNCHECKED: usize = 20;

#[derive(Debug, Default, Serialize)]
pub struct Summary {
    pub files_seen: u64,
    pub files_read: u64,
    pub files_cached: u64,
    /// Cached files whose stored SHA-256 was looked up in new hash lists without a re-read.
    pub files_rechecked: u64,
    pub skipped_large: u64,
    /// Files and folders that were there and could not be checked (no permission, locked, too large,
    /// out of time). Whoever reports the scan must not call it clean without saying so.
    pub unchecked: u64,
    /// The first [`MAX_UNCHECKED`] of them, to name.
    pub unchecked_items: Vec<Unchecked>,
    /// Files read, but with a part nobody could look at (a password, a damaged archive); named in
    /// `unchecked_items` too, as `partly`.
    pub partly: u64,
    pub hits: Vec<Hit>,
    /// The walk ended early because [`Walk::stop`] was set.
    pub stopped: bool,
}

impl Summary {
    /// Notes `path` as not checked. A file deleted since it was listed has nothing left to check.
    fn not_checked(&mut self, path: &Path, why: &'static str) {
        if matches!(std::fs::symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
            return;
        }
        self.unchecked += 1;
        self.name(path, why);
    }

    fn partly_checked(&mut self, path: &Path) {
        self.partly += 1;
        self.name(path, "partly");
    }

    fn name(&mut self, path: &Path, why: &'static str) {
        if self.unchecked_items.len() < MAX_UNCHECKED {
            self.unchecked_items.push(Unchecked { path: path.to_path_buf(), why });
        }
    }
}

pub struct Context<'a> {
    pub pack: Option<&'a Pack>,
    pub reputation: Option<&'a Reputation>,
    pub cache: Cache,
    rules_fp: String,
    hashes_fp: String,
}

/// Everything besides the hash lists that decides a verdict: the engine build and the pack's
/// rules, disabled ids and allow list. Deliberately not the pack version alone: a new pack
/// every few hours that only grows the hash lists must not force a full rescan.
fn rules_fingerprint(pack: Option<&Pack>, reputation: Option<&Reputation>) -> String {
    let mut h = Sha256::new();
    h.update(env!("CARGO_PKG_VERSION").as_bytes());
    h.update(crate::ENGINE.to_le_bytes());
    // YARA rules read the file's content: new rules mean reading files seen clean again.
    h.update(reputation.map(|r| r.yara_digest()).unwrap_or("").as_bytes());
    if let Some(p) = pack {
        h.update(serde_json::to_vec(&(&p.rules, &p.disabled, &p.allow_sha256)).unwrap_or_default());
    }
    hex::encode(h.finalize())
}

impl<'a> Context<'a> {
    pub fn new(pack: Option<&'a Pack>, reputation: Option<&'a Reputation>, cache: Cache) -> Context<'a> {
        let rules_fp = rules_fingerprint(pack, reputation);
        let hashes_fp = reputation.map(|r| r.fingerprint().to_string()).unwrap_or_default();
        Context { pack, reputation, cache, rules_fp, hashes_fp }
    }
}

/// Size and modified time with sub-second precision, of the file itself (never a link target).
fn stamp(path: &Path) -> Option<(u64, u64, u32)> {
    let md = std::fs::symlink_metadata(path).ok()?;
    if !md.is_file() {
        return None;
    }
    let t = md.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
    Some((md.len(), t.as_secs(), t.subsec_nanos()))
}

/// A file that has to be read: what its cache entry will be keyed and stamped with.
struct Job {
    path: PathBuf,
    key: String,
    size: u64,
    mtime_secs: u64,
    mtime_nanos: u32,
}

/// Decides from the cache alone when it can; otherwise says what to read.
fn check_cache(ctx: &mut Context, path: &Path, summary: &mut Summary) -> Option<Job> {
    summary.files_seen += 1;
    let Some((size, secs, nanos)) = stamp(path) else {
        summary.not_checked(path, "unreadable");
        return None;
    };
    if size > MAX_FILE && !crate::large::worth_a_look(path, size) {
        summary.skipped_large += 1;
        summary.not_checked(path, "too_large");
        return None;
    }
    let k = path.to_string_lossy().into_owned();
    if let Some(e) = ctx.cache.entries.get_mut(&k) {
        let unchanged = e.size == size && e.mtime_secs == secs && e.mtime_nanos == nanos;
        let was_clean = e.verdict.is_none_or(|v| v < Severity::Suspicious);
        if unchanged && was_clean && e.rules == ctx.rules_fp {
            if e.hashes == ctx.hashes_fp {
                summary.files_cached += 1;
                if e.partly {
                    summary.partly_checked(path);
                }
                return None;
            }
            if ctx.reputation.and_then(|r| r.lookup(&e.sha256)).is_none() {
                e.hashes = ctx.hashes_fp.clone();
                summary.files_rechecked += 1;
                if e.partly {
                    summary.partly_checked(path);
                }
                return None;
            }
            // Newly listed: read it again to build the full report.
        }
    }
    Some(Job { path: path.to_path_buf(), key: k, size, mtime_secs: secs, mtime_nanos: nanos })
}

/// Reads and scans one file. Needs nothing of the cache, so any thread can do it.
fn run(job: &Job, pack: Option<&Pack>, reputation: Option<&Reputation>) -> Option<Report> {
    if job.size > MAX_FILE {
        return crate::large::scan(&job.path, pack, reputation);
    }
    let bytes = std::fs::read(&job.path).ok()?;
    let name = job.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    Some(crate::scan_named(&name, &bytes, pack, reputation))
}

fn record(ctx: &mut Context, job: Job, report: Option<Report>, summary: &mut Summary) {
    let Some(report) = report else {
        let large = job.size > MAX_FILE;
        summary.skipped_large += u64::from(large);
        summary.not_checked(&job.path, if large { "too_large" } else { "unreadable" });
        return;
    };
    summary.files_read += 1;
    if report.incomplete {
        if report.verdict.is_none_or(|v| v < Severity::Suspicious) {
            summary.not_checked(&job.path, "timeout");
        }
        // Not remembered as clean: the next scan tries again.
        ctx.cache.entries.remove(&job.key);
    } else {
        let partly = report.not_checked().next().is_some();
        if partly && report.verdict.is_none_or(|v| v < Severity::Suspicious) {
            summary.partly_checked(&job.path);
        }
        ctx.cache.entries.insert(
            job.key,
            Entry {
                size: job.size,
                mtime_secs: job.mtime_secs,
                mtime_nanos: job.mtime_nanos,
                verdict: report.verdict,
                partly,
                sha256: report.sha256.clone(),
                rules: ctx.rules_fp.clone(),
                hashes: ctx.hashes_fp.clone(),
            },
        );
    }
    if report.verdict.is_some_and(|v| v >= Severity::Suspicious) {
        summary.hits.push(Hit { path: job.path, report });
    }
}

/// Scans one file, using and updating the cache.
pub fn scan_file(ctx: &mut Context, path: &Path, summary: &mut Summary) {
    if let Some(job) = check_cache(ctx, path, summary) {
        let report = run(&job, ctx.pack, ctx.reputation);
        record(ctx, job, report, summary);
    }
}

/// Files over this are read by one thread at a time, so a folder of installers does not multiply
/// the memory a scan needs.
const LARGE: u64 = 16 * 1024 * 1024;

/// Threads a walk uses when not told: half the processors, four at most. The other half stays with
/// whatever the person is doing.
pub fn default_threads() -> usize {
    (std::thread::available_parallelism().map_or(1, |n| n.get()) / 2).clamp(1, 4)
}

/// How deep a walk goes and what it leaves out.
pub struct Walk<'a> {
    pub max_depth: usize,
    /// Folders not walked into (compared exactly, e.g. `C:\Windows`), on top of
    /// [`targets::skip_dir`].
    pub skip: &'a [PathBuf],
    /// Checked before each folder; when set, the walk returns what it has so far.
    pub stop: Option<&'a AtomicBool>,
    /// Roots under which hidden folders are walked too (USB sticks).
    pub hidden_ok: &'a [PathBuf],
    /// Files read and scanned at the same time; 0 means [`default_threads`].
    pub threads: usize,
}

impl Walk<'_> {
    /// The quick scan: a few known folders, not deep.
    pub fn quick() -> Walk<'static> {
        Walk { max_depth: MAX_DEPTH, skip: &[], stop: None, hidden_ok: &[], threads: 0 }
    }
}

/// Deep enough for a whole drive or a folder the user picked.
pub const DEEP: usize = 24;

/// Walks `roots` (depth-limited, skipping heavy/hidden folders) and scans interesting files.
/// `progress` is called with each file path before it is considered.
pub fn walk(ctx: &mut Context, roots: &[PathBuf], progress: impl FnMut(&Path)) -> Summary {
    walk_with(ctx, roots, &Walk::quick(), progress)
}

/// [`walk`] with its depth, extra skipped folders, a stop flag and the number of threads given.
///
/// This thread walks and keeps the cache; the others read and scan. Findings come back in the order
/// the files were met, however many threads there were.
pub fn walk_with(ctx: &mut Context, roots: &[PathBuf], opts: &Walk, progress: impl FnMut(&Path)) -> Summary {
    let threads = if opts.threads == 0 { default_threads() } else { opts.threads };
    let (pack, reputation) = (ctx.pack, ctx.reputation);
    // A short queue: stopping must not wait for hundreds of files already handed out.
    let (jobs, todo) = mpsc::sync_channel::<(usize, Job)>(threads);
    let todo = Mutex::new(todo);
    let (done, finished) = mpsc::channel::<(usize, Job, Option<Report>)>();
    let large = Mutex::new(());
    std::thread::scope(|scope| {
        for _ in 0..threads {
            let (todo, done, large) = (&todo, done.clone(), &large);
            scope.spawn(move || {
                loop {
                    // The lock is held only while waiting for the next file.
                    let next = todo.lock().unwrap_or_else(|e| e.into_inner()).recv();
                    let Ok((n, job)) = next else { break };
                    let alone = (job.size > LARGE).then(|| large.lock().unwrap_or_else(|e| e.into_inner()));
                    // A reader that panics on one crafted file must not end the scan of all others.
                    let report = catch_unwind(AssertUnwindSafe(|| run(&job, pack, reputation))).unwrap_or(None);
                    drop(alone);
                    if done.send((n, job, report)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(done);
        dispatch(ctx, roots, opts, progress, jobs, finished)
    })
}

fn dispatch(
    ctx: &mut Context,
    roots: &[PathBuf],
    opts: &Walk,
    mut progress: impl FnMut(&Path),
    jobs: mpsc::SyncSender<(usize, Job)>,
    finished: mpsc::Receiver<(usize, Job, Option<Report>)>,
) -> Summary {
    let mut summary = Summary::default();
    let mut order: Vec<(usize, Hit)> = Vec::new();
    let mut take = |ctx: &mut Context, summary: &mut Summary, (n, job, report): (usize, Job, Option<Report>)| {
        record(ctx, job, report, summary);
        order.extend(summary.hits.pop().map(|h| (n, h)));
    };
    let stopped = || opts.stop.is_some_and(|s| s.load(Ordering::Relaxed));
    let mut sent = 0usize;
    let mut stack: Vec<(PathBuf, usize)> = roots.iter().map(|r| (r.clone(), 0)).collect();
    'walk: while let Some((dir, depth)) = stack.pop() {
        if stopped() {
            summary.stopped = true;
            break;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            summary.not_checked(&dir, "folder");
            continue;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                let hidden_ok = opts.hidden_ok.iter().any(|r| path.starts_with(r));
                if depth < opts.max_depth && !targets::skip_dir_in(&path, hidden_ok) && !opts.skip.iter().any(|s| same_dir(s, &path)) {
                    stack.push((path, depth + 1));
                }
            } else if ft.is_file() && (targets::interesting(&path) || targets::in_startup_folder(&path)) {
                if stopped() {
                    summary.stopped = true;
                    break 'walk;
                }
                progress(&path);
                if let Some(job) = check_cache(ctx, &path, &mut summary) {
                    if jobs.send((sent, job)).is_err() {
                        break 'walk;
                    }
                    sent += 1;
                }
                while let Ok(r) = finished.try_recv() {
                    take(ctx, &mut summary, r);
                }
            }
        }
    }
    drop(jobs);
    for r in finished {
        take(ctx, &mut summary, r);
    }
    order.sort_by_key(|(n, _)| *n);
    summary.hits = order.into_iter().map(|(_, h)| h).collect();
    summary
}

/// Windows paths compare without case; elsewhere exactly.
fn same_dir(a: &Path, b: &Path) -> bool {
    if cfg!(windows) {
        a.as_os_str().to_string_lossy().eq_ignore_ascii_case(&b.as_os_str().to_string_lossy())
    } else {
        a == b
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan_with;
    use crate::reputation::HashList;
    use crate::rules::HashSetRef;

    fn tmp(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("genra-scan-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    fn rep(contents: &[&[u8]], severity: Severity, trusted: bool) -> Reputation {
        let text: String = contents.iter().map(|c| format!("{}\n", hex::encode(Sha256::digest(c)))).collect();
        let list = HashList::from_bytes(&HashList::build_from_text(&text).unwrap()).unwrap();
        let r = HashSetRef { file: "t.bin".into(), sha256: String::new(), family: "TestFamily".into(), severity, source: "test".into(), trusted, count: None };
        Reputation::from_lists(vec![(r, list)])
    }

    fn pack(rules: &str) -> Pack {
        Pack::parse(format!(r#"{{"format":1,"version":1,"published":"x","rules":[{rules}]}}"#).as_bytes()).unwrap()
    }

    #[test]
    fn finds_known_bad_hash_and_caches_clean_files() {
        let root = tmp("basic");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/evil.exe"), b"MZ pretend malware").unwrap();
        std::fs::write(root.join("ok.docx"), b"not really a docx").unwrap();
        std::fs::write(root.join("photo.jpg"), b"skipped").unwrap();

        let rep = rep(&[b"MZ pretend malware"], Severity::Suspicious, false);
        let mut ctx = Context::new(None, Some(&rep), Cache::default());
        let s = walk(&mut ctx, std::slice::from_ref(&root), |_| {});
        assert_eq!((s.files_seen, s.files_read, s.hits.len()), (2, 2, 1));
        assert_eq!(s.hits[0].report.findings[0].family, "TestFamily");

        let again = walk(&mut ctx, std::slice::from_ref(&root), |_| {});
        assert_eq!((again.files_cached, again.files_read, again.hits.len()), (1, 1, 1), "clean cached, threat re-read");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn says_what_it_could_not_check() {
        let root = tmp("unchecked");
        std::fs::write(root.join("ok.docx"), b"not really a docx").unwrap();
        let big = std::fs::File::create(root.join("big.zip")).unwrap();
        big.set_len(MAX_FILE + 1).unwrap();
        let mut ctx = Context::new(None, None, Cache::default());
        // A folder that is not there (no Zalo on this computer) hides nothing.
        let s = walk(&mut ctx, &[root.clone(), root.join("missing")], |_| {});
        assert_eq!((s.files_seen, s.unchecked), (2, 1));
        assert_eq!(s.unchecked_items, [Unchecked { path: root.join("big.zip"), why: "too_large" }]);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let set = |p: PathBuf, mode| std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
            std::fs::create_dir(root.join("private")).unwrap();
            std::fs::write(root.join("locked.exe"), b"MZ").unwrap();
            set(root.join("private"), 0o000);
            set(root.join("locked.exe"), 0o000);
            // Root reads everything, so there is nothing to see then.
            let denied = std::fs::read(root.join("locked.exe")).is_err();
            let s = walk(&mut ctx, std::slice::from_ref(&root), |_| {});
            set(root.join("private"), 0o755);
            if denied {
                let mut why: Vec<_> = s.unchecked_items.iter().map(|u| u.why).collect();
                why.sort_unstable();
                assert_eq!((s.unchecked, why), (3, vec!["folder", "too_large", "unreadable"]));
            }
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_locked_file_is_said_at_every_scan() {
        let root = tmp("partly");
        let mut c = cfb::CompoundFile::create(std::io::Cursor::new(Vec::new())).unwrap();
        std::io::Write::write_all(&mut c.create_stream("/EncryptedPackage").unwrap(), &[7u8; 600]).unwrap();
        std::fs::write(root.join("luong.xlsx"), c.into_inner().into_inner()).unwrap();
        let mut ctx = Context::new(None, None, Cache::default());
        for cached in [0, 1] {
            let s = walk(&mut ctx, std::slice::from_ref(&root), |_| {});
            assert_eq!((s.files_cached, s.partly, s.unchecked, s.unchecked_items[0].why), (cached, 1, 0, "partly"));
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn many_threads_find_the_same_in_the_same_order() {
        let root = tmp("threads");
        for d in 0..6 {
            std::fs::create_dir_all(root.join(format!("d{d}"))).unwrap();
            for f in 0..40 {
                let bad = f % 7 == 0;
                std::fs::write(root.join(format!("d{d}/{f}.exe")), if bad { b"bad".to_vec() } else { format!("{d}/{f}").into_bytes() }).unwrap();
            }
        }
        let rep = rep(&[b"bad"], Severity::Suspicious, false);
        let scan = |threads: usize| {
            let mut ctx = Context::new(None, Some(&rep), Cache::default());
            let s = walk_with(&mut ctx, std::slice::from_ref(&root), &Walk { threads, ..Walk::quick() }, |_| {});
            (s.files_seen, s.files_read, ctx.cache.len(), s.hits.into_iter().map(|h| h.path).collect::<Vec<_>>())
        };
        let one = scan(1);
        assert_eq!((one.0, one.1, one.2, one.3.len()), (240, 240, 240, 36));
        assert_eq!(one, scan(4));
        // Stopped before it starts: nothing is read.
        let stop = AtomicBool::new(true);
        let mut ctx = Context::new(None, Some(&rep), Cache::default());
        let s = walk_with(&mut ctx, std::slice::from_ref(&root), &Walk { stop: Some(&stop), ..Walk::quick() }, |_| {});
        assert!(s.stopped && s.files_read == 0);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_file_cached_clean_is_caught_by_a_new_hash_list_without_rereading_others() {
        let root = tmp("newlist");
        std::fs::write(root.join("a.exe"), b"later listed").unwrap();
        std::fs::write(root.join("b.exe"), b"stays clean").unwrap();
        let old = rep(&[b"something else"], Severity::Suspicious, false);
        let mut ctx = Context::new(None, Some(&old), Cache::default());
        assert!(walk(&mut ctx, std::slice::from_ref(&root), |_| {}).hits.is_empty());

        let new = rep(&[b"something else", b"later listed"], Severity::Suspicious, false);
        let mut ctx = Context::new(None, Some(&new), ctx.cache);
        let s = walk(&mut ctx, std::slice::from_ref(&root), |_| {});
        assert_eq!(s.hits.len(), 1, "newly listed file found");
        assert_eq!((s.files_read, s.files_rechecked), (1, 1), "clean file checked by stored hash, not read");

        let s = walk(&mut ctx, std::slice::from_ref(&root), |_| {});
        assert_eq!((s.files_cached, s.files_read), (1, 1));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn new_yara_rules_read_files_seen_clean_again() {
        let root = tmp("newyara");
        std::fs::write(root.join("a.js"), b"var x = 'genra-yara-cache-marker';").unwrap();
        let none = Reputation::default();
        let mut ctx = Context::new(None, Some(&none), Cache::default());
        assert!(walk(&mut ctx, std::slice::from_ref(&root), |_| {}).hits.is_empty());
        let y = crate::yara::YaraRules::compile("rule Cache_Marker { strings: $a = \"genra-yara-cache-marker\" condition: $a }").unwrap();
        let with = Reputation::default().with_yara(y, "d1");
        let mut ctx = Context::new(None, Some(&with), ctx.cache);
        let s = walk(&mut ctx, std::slice::from_ref(&root), |_| {});
        assert_eq!((s.hits.len(), s.files_read), (1, 1), "read and scanned again, not just looked up by hash");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn new_rules_invalidate_the_cache_and_survive_a_save() {
        let root = tmp("newrules");
        std::fs::write(root.join("a.exe"), b"needle inside").unwrap();
        let sha = hex::encode(Sha256::digest(b"needle inside"));
        let p1 = pack("");
        let mut ctx = Context::new(Some(&p1), None, Cache::default());
        assert!(walk(&mut ctx, std::slice::from_ref(&root), |_| {}).hits.is_empty());
        let cache_file = root.join("cache.json");
        ctx.cache.save(&cache_file).unwrap();

        let p2 = pack(&format!(r#"{{"id":"r","family":"F","severity":"malware","message_vi":"m","when":{{"sha256_any":["{sha}"]}}}}"#));
        let mut ctx = Context::new(Some(&p2), None, Cache::load(&cache_file));
        assert_eq!(ctx.cache.len(), 1, "cache reloaded");
        let s = walk(&mut ctx, std::slice::from_ref(&root), |_| {});
        assert_eq!((s.files_read, s.hits.len()), (1, 1), "rule change forces a re-read");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn same_size_rewrite_within_a_second_is_seen() {
        let root = tmp("mtime");
        let f = root.join("a.exe");
        std::fs::write(&f, b"clean version!").unwrap();
        let rep = rep(&[b"bad1 version!!"], Severity::Suspicious, false);
        let mut ctx = Context::new(None, Some(&rep), Cache::default());
        walk(&mut ctx, std::slice::from_ref(&root), |_| {});
        std::fs::write(&f, b"bad1 version!!").unwrap();
        let t = std::fs::metadata(&f).unwrap().modified().unwrap();
        let first = ctx.cache.entries.values().next().unwrap().clone();
        let d = t.duration_since(UNIX_EPOCH).unwrap();
        // Same second, different nanoseconds: second-precision caching would miss this rewrite.
        assert_eq!(first.size, 14);
        let mut forged = first.clone();
        forged.mtime_secs = d.as_secs();
        forged.mtime_nanos = d.subsec_nanos().wrapping_add(1) % 1_000_000_000;
        ctx.cache.entries.insert(f.to_string_lossy().into_owned(), forged);
        let s = walk(&mut ctx, std::slice::from_ref(&root), |_| {});
        assert_eq!(s.hits.len(), 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn xlstart_files_are_scanned_whatever_their_extension() {
        let root = tmp("xlstart");
        let xl = root.join("Excel").join("XLSTART");
        std::fs::create_dir_all(&xl).unwrap();
        std::fs::write(xl.join("PERSONAL"), b"worm body").unwrap();
        std::fs::write(root.join("PERSONAL"), b"worm body").unwrap();
        let rep = rep(&[b"worm body"], Severity::Suspicious, false);
        let mut ctx = Context::new(None, Some(&rep), Cache::default());
        let s = walk(&mut ctx, std::slice::from_ref(&root), |_| {});
        assert_eq!(s.hits.len(), 1, "only the copy in XLSTART");
        assert!(s.hits[0].path.starts_with(&xl));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn hash_feed_hits_alone_never_quarantine_unless_trusted() {
        let bytes = b"listed file";
        let feed = rep(&[bytes], Severity::Malware, false);
        let r = scan_with(bytes, None, Some(&feed));
        assert_eq!(r.verdict, Some(Severity::Malware));
        assert!(!r.should_quarantine(), "untrusted feed: report, do not move");
        let curated = rep(&[bytes], Severity::Malware, true);
        assert!(scan_with(bytes, None, Some(&curated)).should_quarantine());
        let sha = hex::encode(Sha256::digest(bytes));
        let p = pack(&format!(r#"{{"id":"r","family":"F","severity":"malware","message_vi":"m","when":{{"sha256_any":["{sha}"]}}}}"#));
        assert!(scan_with(bytes, Some(&p), Some(&feed)).should_quarantine(), "a reviewed rule says malware");
    }

    #[test]
    fn walk_with_skips_named_folders_and_stops_when_asked() {
        let root = tmp("walk-with");
        let keep = root.join("keep");
        let sys = root.join("Windows");
        std::fs::create_dir_all(&keep).unwrap();
        std::fs::create_dir_all(&sys).unwrap();
        std::fs::write(keep.join("a.docx"), b"x").unwrap();
        std::fs::write(sys.join("b.docx"), b"x").unwrap();
        let mut ctx = Context::new(None, None, Cache::default());
        let skip = [sys.clone()];
        let opts = Walk { max_depth: DEEP, skip: &skip, stop: None, hidden_ok: &[], threads: 0 };
        let s = walk_with(&mut ctx, std::slice::from_ref(&root), &opts, |_| {});
        assert_eq!(s.files_seen, 1, "the skipped folder is not walked");
        assert!(!s.stopped);
        let stop = AtomicBool::new(true);
        let opts = Walk { max_depth: DEEP, skip: &[], stop: Some(&stop), hidden_ok: &[], threads: 0 };
        let s = walk_with(&mut ctx, std::slice::from_ref(&root), &opts, |_| {});
        assert!(s.stopped);
        assert_eq!(s.files_seen, 0);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn hidden_folders_are_walked_only_under_allowed_roots() {
        let root = tmp("hidden-ok");
        let hid = root.join(".worm");
        std::fs::create_dir_all(&hid).unwrap();
        std::fs::write(hid.join("a.xls"), b"x").unwrap();
        let mut ctx = Context::new(None, None, Cache::default());
        let s = walk(&mut ctx, std::slice::from_ref(&root), |_| {});
        assert_eq!(s.files_seen, 0, "hidden folders are skipped by default");
        let ok = [root.clone()];
        let opts = Walk { max_depth: DEEP, skip: &[], stop: None, hidden_ok: &ok, threads: 0 };
        let s = walk_with(&mut ctx, std::slice::from_ref(&root), &opts, |_| {});
        assert_eq!(s.files_seen, 1, "a USB root walks its hidden folders");
        let _ = std::fs::remove_dir_all(&root);
    }
}
