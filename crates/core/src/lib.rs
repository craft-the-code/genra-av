//! Genra AV core: reads a file, extracts what rules match on, and returns a verdict.
//! It never runs the file's code, never writes to it, and never sends it anywhere.

mod archive;
pub mod cabinet;
pub mod clean;
pub mod extract;
pub mod facts;
#[cfg(test)]
mod fuzz_seeds;
pub mod heur;
pub mod iso;
pub mod large;
pub mod msi;
pub mod ovba;
pub mod paths;
pub mod pdf;
pub mod pe;
pub mod programs;
pub mod quarantine;
pub mod rar;
pub mod reputation;
pub mod rtf;
pub mod rules;
pub mod scanner;
pub mod sevenz;
pub mod tar;
pub mod targets;
pub mod yara;

use extract::{Kind, VbaModule};
use rules::{Pack, Severity};
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Debug, Serialize)]
pub struct Finding {
    pub rule: String,
    pub family: String,
    pub severity: Severity,
    pub message_vi: String,
    /// English, when the rule carries it (`None`: show `message_vi`).
    pub message_en: Option<String>,
    /// Whether this finding on its own may move the file into quarantine. False for a match on
    /// a public hash feed that is not marked `trusted` (anyone can upload a clean file there).
    pub auto_quarantine: bool,
}

impl Finding {
    fn known_hash(hit: &rules::HashSetRef) -> Finding {
        Finding {
            rule: format!("hash.{}", hit.file.trim_end_matches(".bin")),
            family: hit.family.clone(),
            severity: hit.severity,
            message_vi: format!("Tệp này khớp với mã độc đã biết ({}).", hit.source),
            message_en: Some(format!("This file matches known malware ({}).", hit.source)),
            auto_quarantine: hit.trusted,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub sha256: String,
    pub kind: Kind,
    pub vba_modules: Vec<VbaModule>,
    pub findings: Vec<Finding>,
    /// Highest severity found; `None` means nothing to report.
    pub verdict: Option<Severity>,
    /// The file's hash is on the pack's allow list, so rule matches were dropped.
    pub allowed: bool,
    /// The scan ran out of time: another try may see more, so this result is not remembered.
    pub incomplete: bool,
    /// An archive or disk image: a container of other files, most of them likely the user's own.
    pub container: bool,
}

impl Report {
    /// Whether Genra is sure this is, or holds, malware: a rule, a built-in heuristic or a trusted hash
    /// list says so. A hit on an untrusted hash feed alone never counts.
    pub fn sure(&self) -> bool {
        self.findings.iter().any(|f| f.severity == Severity::Malware && f.auto_quarantine)
    }

    /// Whether the file may be moved without asking. The one place this is decided, whoever found
    /// what: Genra's rules, YARA, a hash list or Windows Defender. What was found on a file inside
    /// (`rule@zip`) never moves the outer one, and a backup is not taken away for one of its files:
    /// an archive goes only when its own hash is known malware.
    pub fn should_quarantine(&self) -> bool {
        self.findings.iter().any(|f| f.severity == Severity::Malware && f.auto_quarantine && !f.rule.contains('@') && (!self.container || f.rule.starts_with("hash.")))
    }
}

impl Report {
    /// The notes that say a part of the file was not checked (locked, damaged, too large, out of
    /// time). With one of these the file must not be called safe.
    pub fn not_checked(&self) -> impl Iterator<Item = &Finding> {
        self.findings.iter().filter(|f| {
            f.severity == Severity::Info && (matches!(f.family.as_str(), "archive" | "unreadable") || f.rule.starts_with("builtin.workbook_encrypted"))
        })
    }
}

/// Macro entry points that run without the user asking (Office runs them on open/close).
const AUTO_EXEC: &[&str] = &[
    "auto_open", "auto_close", "autoopen", "autoclose", "autoexec", "workbook_open",
    "workbook_beforeclose", "document_open", "document_close", "presentation_open", "workbook_activate",
    "document_new", "inkpicture1_painted", "_onconnecting", "_layout(",
];
/// Calls that reach outside the document: other programs, the network, other files.
const REACHES_OUT: &[&str] = &[
    "shell", "createobject", "urldownloadtofile", "powershell", "wscript", "mshta", "regsvr32",
    "savecopyas", "startuppath", "xlstart", "onsheetactivate", "vbproject", "codemodule", "kill ",
    // Windows called directly, or through management objects: no "Shell" in sight.
    "winmgmts", "win32_process", "xmlhttp", "savetofile", "virtualalloc", "rtlmovememory", "createthread", "enumwindows",
    "callbyname",
];

/// Version of the built-in checks. Part of the scan cache's fingerprint: raising it makes every
/// cached "clean" verdict be checked again with the new checks.
pub const ENGINE: u32 = 7;

/// [`scan_with`] plus the checks that need the file's name: disguised names, scripts and shortcuts
/// by type, and what is inside archives (each entry scanned the same way, a few levels deep).
pub fn scan_named(name: &str, bytes: &[u8], pack: Option<&Pack>, reputation: Option<&reputation::Reputation>) -> Report {
    guarded(bytes, pack, reputation, || {
        // One YARA time budget for the file and every archive entry inside it.
        yara::with_budget(|| {
            extract::with_shared_budget(|| {
                let mut r = scan_named_at(name, bytes, archive::Scan { pack, reputation, depth: 0 });
                r.incomplete = yara::spent() || extract::out_of_time();
                if r.incomplete && !r.allowed && r.verdict < Some(Severity::Suspicious) {
                    r.findings.push(Finding {
                        rule: "builtin.scan_incomplete".into(),
                        family: "unreadable".into(),
                        severity: Severity::Info,
                        message_vi: "Genra hết thời gian trước khi kiểm tra xong tệp này. Hãy kiểm tra lại khi máy bớt bận.".into(),
                        message_en: Some("Genra ran out of time before it finished checking this file. Check it again when the computer is less busy.".into()),
                        auto_quarantine: false,
                    });
                    r.verdict = Some(Severity::Info);
                }
                r
            })
        })
    })
}

/// Runs a scan so that a reader failing on one crafted or odd file ends neither the scan of all the
/// others nor in silence: that file is reported as not checked, never as clean.
fn guarded(bytes: &[u8], pack: Option<&Pack>, reputation: Option<&reputation::Reputation>, scan: impl FnOnce() -> Report) -> Report {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(scan)).unwrap_or_else(|_| {
        let sha256 = hex::encode(Sha256::digest(bytes));
        let allowed = pack.is_some_and(|p| p.allow_sha256.iter().any(|h| h.eq_ignore_ascii_case(&sha256)));
        let mut findings = Vec::new();
        if !allowed {
            findings.push(Finding {
                rule: "builtin.scan_failed".into(),
                family: "unreadable".into(),
                severity: Severity::Suspicious,
                message_vi: "Genra gặp lỗi khi đọc tệp này nên chưa kiểm tra được: chỉ mở nếu bạn tin người gửi.".into(),
                message_en: Some("Genra failed while reading this file, so it has not been checked: open it only if you trust the sender.".into()),
                auto_quarantine: false,
            });
            if let Some(hit) = reputation.and_then(|r| r.lookup(&sha256)) {
                findings.push(Finding::known_hash(hit));
            }
        }
        let verdict = findings.iter().map(|f| f.severity).max();
        Report { sha256, kind: extract::kind(bytes), vba_modules: Vec::new(), findings, verdict, allowed, incomplete: false, container: false }
    })
}

#[cfg(test)]
#[test]
fn a_reader_that_fails_is_reported_not_silent() {
    let r = guarded(b"x", None, None, || panic!("a bug in a reader (expected in this test)"));
    assert_eq!((r.verdict, r.findings[0].rule.as_str(), r.sha256.len()), (Some(Severity::Suspicious), "builtin.scan_failed", 64));
}

fn scan_named_at(name: &str, bytes: &[u8], scan: archive::Scan<'_>) -> Report {
    let mut report = scan_with(bytes, scan.pack, scan.reputation);
    if report.allowed {
        return report;
    }
    report.container = archive::is_container(bytes);
    let mut extra = heur::name_findings(name);
    extra.extend(heur::script_findings(name, bytes));
    let shapes = heur::script_shape_findings(name, bytes);
    // One script, one verdict: a shape finding only adds when the older check said nothing.
    if !extra.iter().any(|f| f.family == "script") {
        extra.extend(shapes);
    } else {
        extra.extend(shapes.into_iter().filter(|f| f.rule == "builtin.script_memory_load" || f.rule == "builtin.script_defender_exclusion"));
    }
    extra.extend(heur::url_findings(name, bytes));
    extra.extend(heur::lnk_findings(bytes));
    if rtf::is_rtf(bytes) {
        extra.extend(rtf::findings(bytes));
    }
    if report.kind == extract::Kind::Ole {
        extra.extend(rtf::ole_findings(bytes));
    }
    extra.extend(pdf::findings(bytes));
    extra.extend(programs::findings(name, bytes));
    if report.kind == extract::Kind::Zip {
        // Nothing when it is no Office file.
        extra.extend(office_object_findings(bytes));
    }
    extra.extend(archive::findings(name, bytes, scan));
    report.findings.extend(extra);
    report.verdict = report.findings.iter().map(|f| f.severity).max();
    report
}

/// Parts of an Office Open XML file that run code without macros: an RTF chunk (`altChunk`, Word
/// renders it as if it were the document) and embedded OLE objects, checked for the Equation
/// Editor and OLE2Link like an RTF's objects.
fn office_object_findings(bytes: &[u8]) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    extract::office_objects(bytes, |data| {
        let found = if rtf::is_rtf(data) { rtf::findings(data) } else { rtf::ole_findings(data) };
        for f in found {
            if !out.iter().any(|o| o.rule == f.rule) {
                out.push(f);
            }
        }
    });
    out
}

pub fn scan(bytes: &[u8], pack: Option<&Pack>) -> Report {
    scan_with(bytes, pack, None)
}

/// Like [`scan`], and also looks the file's hash up in the pack's hash lists.
pub fn scan_with(bytes: &[u8], pack: Option<&Pack>, reputation: Option<&reputation::Reputation>) -> Report {
    let sha256 = hex::encode(Sha256::digest(bytes));
    let kind = extract::kind(bytes);
    let facts = extract::facts(bytes);
    let mut findings = Vec::new();

    if let Some(pack) = pack {
        for rule in pack.rules.iter().filter(|r| !pack.disabled.contains(&r.id)) {
            if matches(rule, &sha256, &facts.vba) {
                findings.push(Finding {
                    rule: rule.id.clone(),
                    family: rule.family.clone(),
                    severity: rule.severity,
                    message_vi: rule.message_vi.clone(),
                    message_en: rule.message_en.clone(),
                    auto_quarantine: true,
                });
            }
        }
    }
    if let Some(hit) = reputation.and_then(|r| r.lookup(&sha256)) {
        findings.push(Finding::known_hash(hit));
    }
    findings.extend(builtin(&facts));
    if let Some(y) = reputation.and_then(|r| r.yara()) {
        let off = |id: &str| pack.is_some_and(|p| p.disabled.iter().any(|d| d == id));
        findings.extend(y.findings(bytes).into_iter().filter(|f| !off(&f.rule)));
    }

    let allowed = pack.is_some_and(|p| p.allow_sha256.iter().any(|h| h.eq_ignore_ascii_case(&sha256)));
    if allowed {
        findings.clear();
    }
    let verdict = findings.iter().map(|f| f.severity).max();
    Report { sha256, kind, vba_modules: facts.vba, findings, verdict, allowed, incomplete: false, container: false }
}

fn matches(rule: &rules::Rule, sha256: &str, vba: &[VbaModule]) -> bool {
    let w = &rule.when;
    let any_set = !w.sha256_any.is_empty()
        || !w.vba_module_name_any.is_empty()
        || !w.vba_source_all.is_empty()
        || !w.vba_source_any.is_empty();
    if !any_set {
        return false;
    }
    if !w.sha256_any.is_empty() && !w.sha256_any.iter().any(|h| h.eq_ignore_ascii_case(sha256)) {
        return false;
    }
    if !w.vba_module_name_any.is_empty()
        && !vba.iter().any(|m| w.vba_module_name_any.iter().any(|n| n.eq_ignore_ascii_case(&m.name)))
    {
        return false;
    }
    let lowered: Vec<String> = vba.iter().map(|m| m.source.to_ascii_lowercase()).collect();
    if !w.vba_source_all.is_empty()
        && !lowered.iter().any(|src| w.vba_source_all.iter().all(|s| src.contains(&s.to_ascii_lowercase())))
    {
        return false;
    }
    if !w.vba_source_any.is_empty()
        && !lowered.iter().any(|src| w.vba_source_any.iter().any(|s| src.contains(&s.to_ascii_lowercase())))
    {
        return false;
    }
    true
}

/// Heuristics that work with no pack at all, so a fresh install is never blind to macros.
fn builtin(facts: &extract::Facts) -> Vec<Finding> {
    let mut out = Vec::new();
    if facts.vba_unreadable {
        out.push(Finding {
            rule: "builtin.vba_unreadable".into(),
            family: "macro".into(),
            severity: Severity::Suspicious,
            message_vi: "Tệp có macro nhưng không đọc được mã: không nên mở bằng Excel/Word.".into(),
            message_en: Some("The file has macros whose code cannot be read: do not open it in Excel or Word.".into()),
            auto_quarantine: true,
        });
    }
    // An Auto_Open name alone runs nothing: report XLM only when there is a macro sheet, or the
    // name sits beside VBA it would start.
    let sheets = facts.xlm.iter().any(|x| x.starts_with("Excel 4.0 macro sheet"));
    if sheets || (!facts.xlm.is_empty() && !facts.vba.is_empty()) {
        let runs = facts.xlm.iter().any(|x| x.contains("runs a macro"));
        out.push(Finding {
            rule: if runs { "builtin.xlm_autorun" } else { "builtin.xlm_macro" }.into(),
            family: "macro".into(),
            severity: Severity::Suspicious,
            message_vi: if runs {
                "Tệp có macro Excel 4.0 tự chạy khi mở: kiểu macro cũ mà phần mềm độc hại hay dùng để né quét."
            } else {
                "Tệp có trang macro Excel 4.0: kiểu macro cũ mà phần mềm độc hại hay dùng để né quét."
            }
            .into(),
            message_en: Some(
                if runs {
                    "The file has Excel 4.0 macros that run when it opens: an old macro type malware uses to avoid scanners."
                } else {
                    "The file has an Excel 4.0 macro sheet: an old macro type malware uses to avoid scanners."
                }
                .into(),
            ),
            auto_quarantine: true,
        });
    }
    if facts.partly {
        out.push(Finding {
            rule: "builtin.archive_partly_checked".into(),
            family: "archive".into(),
            severity: Severity::Info,
            message_vi: "Genra chưa xem được hết macro của các tệp Office bên trong tệp nén này (quá nhiều hoặc quá lớn).".into(),
            message_en: Some("Genra could not check the macros of every Office file inside this archive (too many or too large).".into()),
            auto_quarantine: false,
        });
    }
    if facts.workbook_encrypted {
        out.push(Finding {
            rule: "builtin.workbook_encrypted".into(),
            family: "macro".into(),
            severity: Severity::Info,
            message_vi: "Tệp Excel có mật khẩu nên Genra không kiểm được macro Excel 4.0 bên trong.".into(),
            message_en: Some("The Excel file is password-protected, so Genra cannot check it for Excel 4.0 macros.".into()),
            auto_quarantine: false,
        });
    }
    if facts.document_encrypted {
        out.push(Finding {
            rule: "builtin.document_encrypted".into(),
            family: "unreadable".into(),
            severity: Severity::Info,
            message_vi: "Tệp có mật khẩu nên Genra không xem được gì bên trong.".into(),
            message_en: Some("The file is password-protected, so Genra could not look at anything inside.".into()),
            auto_quarantine: false,
        });
    }
    if !facts.remote_templates.is_empty() {
        out.push(Finding {
            rule: "builtin.remote_template".into(),
            family: "remote_template".into(),
            severity: Severity::Suspicious,
            message_vi: "Tệp tự tải nội dung từ ngoài máy khi mở: cách hay dùng để kéo mã độc về.".into(),
            message_en: Some("The file loads content from outside the computer when it opens: a common way to pull in malware.".into()),
            auto_quarantine: true,
        });
    }
    if facts.vba.is_empty() {
        return out;
    }
    let all: String = facts.vba.iter().map(|m| m.source.to_ascii_lowercase()).collect::<Vec<_>>().join("\n");
    let auto = AUTO_EXEC.iter().any(|k| all.contains(k));
    let reach = REACHES_OUT.iter().any(|k| all.contains(k));
    let (rule, severity, msg, msg_en) = match (auto, reach) {
        (true, true) => (
            "builtin.macro_autoexec_reaches_out",
            Severity::Suspicious,
            "Macro tự chạy khi mở tệp và can thiệp ra ngoài tệp (chép tệp, chạy chương trình…).",
            "A macro runs when the file opens and reaches outside the file (copies files, runs programs…).",
        ),
        _ => ("builtin.macro_present", Severity::Info, "Tệp có macro VBA.", "The file has VBA macros."),
    };
    out.push(Finding {
        rule: rule.into(),
        family: "macro".into(),
        severity,
        message_vi: msg.into(),
        message_en: Some(msg_en.into()),
        auto_quarantine: true,
    });
    out
}
