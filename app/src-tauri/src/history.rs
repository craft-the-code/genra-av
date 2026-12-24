//! "Lịch sử & hoàn tác": what Genra checked, moved aside or repaired, newest first, with the undo
//! that goes with each. Kept in `<data_dir>/history.json`.

use anyhow::Result;
use genra_av_core::rules::Severity;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const KEEP: usize = 200;
/// Files listed per quick scan, so the list survives a restart without growing the file much.
pub const MAX_ITEMS: usize = 100;

/// One file a quick scan found, kept so "Tệp tìm thấy" can list it after the app restarts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HitItem {
    pub path: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Severity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    #[serde(default)]
    pub hash_only: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Check,
    QuickScan,
    Quarantine,
    /// "Dọn sạch giúp tôi": the file, Excel's startup folder and other infected files.
    Repair,
    /// "Sửa giúp tôi" on a health item; `family` holds the fix id.
    Fix,
    /// "Tắt" on a startup item; `name` is the item.
    StartupOff,
    /// A repair that failed and could not put everything back: "Hoàn tác" tries again.
    Unfinished,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Undo {
    /// Put a quarantined file back (`quarantine::Quarantine::restore`).
    Quarantine { id: String },
    /// Undo a whole journal group (a repair, a fix, a startup item switched off).
    Group { id: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    /// Unix seconds.
    pub at: i64,
    pub kind: Kind,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Severity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    /// Repair: where the files it dealt with were found. `path` is the clean copy, which may have another name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    /// Quick scan: files looked at, and how many needed action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hits: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undo: Option<Undo>,
    #[serde(default)]
    pub undone: bool,
    /// When it was undone: the files are as they were before from then on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undone_at: Option<i64>,
    /// Scan: when it began.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started: Option<i64>,
    /// Files this entry found or brought back that the user chose to ignore since.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignored: Vec<String>,
    /// Repair: the file itself is still there (Windows would not let go of it).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub left: bool,
    /// Scan: files read with a part nobody could look at.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub partly: u32,
    /// Quick scan: stopped part way, so it saw only some of the computer.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stopped: bool,
    /// Folder scan: how many folders were picked (`path` holds the first).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub folders: u32,
    /// Quick scan: the files it found (at most [`MAX_ITEMS`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<HitItem>,
    /// Files and folders a scan could not check, or 1 for a checked file with a part Genra could
    /// not look at: such a row is never shown as safe.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unchecked: u32,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

impl Entry {
    /// Whether the entry speaks of this file: checked, moved, repaired, or found by a scan.
    pub fn names(&self, path: &str) -> bool {
        self.path.as_deref() == Some(path) || self.sources.iter().any(|s| s == path) || self.items.iter().any(|i| i.path == path)
    }

    /// Nothing is lost with it: a check that found nothing, or something ignored since.
    fn spare(&self) -> bool {
        self.kind == Kind::Check && (self.verdict.is_none() || !self.ignored.is_empty())
    }

    /// An entry made now, with nothing else known about it yet.
    pub fn new(kind: Kind, name: impl Into<String>) -> Entry {
        Entry {
            id: crate::util::new_id(),
            at: crate::util::now(),
            kind,
            name: name.into(),
            path: None,
            sources: Vec::new(),
            verdict: None,
            family: None,
            files: None,
            hits: None,
            undo: None,
            undone: false,
            undone_at: None,
            started: None,
            ignored: Vec::new(),
            left: false,
            partly: 0,
            stopped: false,
            folders: 0,
            items: Vec::new(),
            unchecked: 0,
        }
    }
}

pub struct History {
    path: PathBuf,
    pub entries: Vec<Entry>,
}

impl History {
    pub fn load(data: &Path) -> History {
        let path = data.join("history.json");
        let entries = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        History { path, entries }
    }

    pub fn push(&mut self, e: Entry) -> Result<()> {
        self.entries.insert(0, e);
        while self.entries.len() > KEEP {
            // Checking many files at once must push out neither an undo, nor the last scan, nor a find
            // that still waits for the user.
            let old = &self.entries[1..];
            // The newest scan is what the overview speaks of.
            let newest = old.iter().position(|e| e.kind == Kind::QuickScan);
            let i = old
                .iter()
                .rposition(Entry::spare)
                .or_else(|| old.iter().rposition(|e| e.kind == Kind::QuickScan && e.items.is_empty()).filter(|i| Some(*i) != newest))
                .map_or(self.entries.len() - 1, |i| i + 1);
            let gone = self.entries.remove(i);
            // A clean check answered the finds before it: without it they would wait again.
            if gone.kind == Kind::Check && gone.verdict.is_none() && gone.unchecked == 0 && gone.path.is_some() {
                let mut at = 0;
                self.entries.retain(|e| {
                    at += 1;
                    at <= i || e.kind != Kind::Check || e.path != gone.path
                });
            }
        }
        self.save()
    }

    pub fn mark_undone(&mut self, undo: &Undo) -> Result<()> {
        for e in self.entries.iter_mut().filter(|e| e.undo.as_ref() == Some(undo)) {
            e.undone = true;
            e.undone_at = Some(crate::util::now());
        }
        self.save()
    }

    /// The user ignores the file at `path`: scans that found it no longer list it as waiting.
    pub fn settle(&mut self, path: &str) -> Result<()> {
        for e in self.entries.iter_mut().filter(|e| e.names(path) && !e.ignored.iter().any(|p| p == path)) {
            e.ignored.push(path.to_string());
        }
        self.save()
    }

    fn save(&self) -> Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        crate::util::write_atomic(&self.path, &serde_json::to_vec_pretty(&self.entries)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persists_newest_first_and_marks_undone() {
        let dir = std::env::temp_dir().join(format!("genra-app-history-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut h = History::load(&dir);
        let entry = |id: &str, undo: Option<Undo>| Entry { id: id.into(), undo, ..Entry::new(Kind::Quarantine, id) };
        h.push(entry("a", None)).unwrap();
        h.push(entry("b", Some(Undo::Quarantine { id: "q1".into() }))).unwrap();
        h.mark_undone(&Undo::Quarantine { id: "q1".into() }).unwrap();
        let again = History::load(&dir);
        assert_eq!(again.entries.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(), ["b", "a"]);
        assert!(again.entries[0].undone && again.entries[0].undone_at.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn many_checks_do_not_push_out_an_undo() {
        let dir = std::env::temp_dir().join(format!("genra-app-history-full-{}", std::process::id()));
        let mut h = History { path: dir.join("history.json"), entries: Vec::new() };
        h.push(Entry { undo: Some(Undo::Group { id: "g".into() }), ..Entry::new(Kind::Repair, "a.xls") }).unwrap();
        h.entries.extend((0..KEEP).map(|i| Entry::new(Kind::Check, i.to_string())));
        h.push(Entry::new(Kind::Check, "newest")).unwrap();
        assert_eq!(h.entries.len(), KEEP);
        assert_eq!(h.entries[0].name, "newest");
        assert!(h.entries.iter().any(|e| e.kind == Kind::Repair));
        // A find among them still waits: clean checks go first, however new.
        h.entries[KEEP - 2].verdict = Some(Severity::Malware);
        h.entries[KEEP - 2].name = "found".into();
        for i in 0..KEEP {
            h.push(Entry::new(Kind::Check, format!("later {i}"))).unwrap();
        }
        assert!(h.entries.iter().any(|e| e.name == "found") && h.entries.iter().any(|e| e.kind == Kind::Repair));
        h.entries.iter_mut().for_each(|e| e.kind = Kind::Fix);
        h.push(Entry::new(Kind::Check, "only check")).unwrap();
        assert_eq!((h.entries.len(), h.entries[0].name.as_str()), (KEEP, "only check"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_find_that_was_cleared_does_not_outlive_what_cleared_it() {
        let dir = std::env::temp_dir().join(format!("genra-app-history-cleared-{}", std::process::id()));
        let check = |verdict| Entry { path: Some("/x/a.exe".into()), verdict, ..Entry::new(Kind::Check, "a.exe") };
        let mut h = History { path: dir.join("history.json"), entries: vec![check(None), check(Some(Severity::Malware))] };
        h.entries.splice(0..0, (0..KEEP - 2).map(|_| Entry::new(Kind::Fix, "")));
        h.push(Entry::new(Kind::Fix, "")).unwrap();
        assert!(h.entries.iter().all(|e| e.kind == Kind::Fix));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quick_scan_items_round_trip_and_old_files_still_load() {
        let old = r#"[{"id":"a","at":1,"kind":"quick_scan","name":"","files":3,"hits":1}]"#;
        let e: Vec<Entry> = serde_json::from_str(old).unwrap();
        assert!(e[0].items.is_empty(), "history written before items existed");
        let mut e = e[0].clone();
        e.items.push(HitItem {
            path: "/x/a.xls".into(),
            name: "a.xls".into(),
            verdict: Some(Severity::Malware),
            family: Some("kangatang".into()),
            hash_only: false,
        });
        let back: Entry = serde_json::from_str(&serde_json::to_string(&e).unwrap()).unwrap();
        assert_eq!(back.items, e.items);
        let dir = std::env::temp_dir().join(format!("genra-app-history-settle-{}", std::process::id()));
        let mut h = History { path: dir.join("history.json"), entries: vec![e] };
        h.settle("/x/a.xls").unwrap();
        assert!(History::load(&dir).entries[0].ignored == ["/x/a.xls"], "ignored files stay ignored after a restart");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
