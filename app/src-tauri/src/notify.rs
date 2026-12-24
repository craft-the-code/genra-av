//! Notifications that lead somewhere: a click opens the window on the file it is about
//! (docs/ux/usability-audit.md: "one notification that carries its own fix").
//!
//! Windows reports a click only while the notification is on screen, not from its notification
//! centre; the tray icon's dot (tray.rs) is there for the ones that were missed.

use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Mutex;
use tauri::AppHandle;
use tauri_plugin_notification::NotificationExt;

/// What a click on a notification brings up.
#[derive(Debug, Clone, PartialEq)]
pub enum Opens {
    /// The window as it is.
    Window,
    /// The result of this file.
    File(String),
}

/// Notifications a click can still come from; older ones only bring the window up.
const KEEP: usize = 50;
static SHOWN: Mutex<Vec<(i32, Opens)>> = Mutex::new(Vec::new());
static NEXT: AtomicI32 = AtomicI32::new(1);

fn remember(opens: Opens) -> i32 {
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut s) = SHOWN.lock() {
        s.push((id, opens));
        let extra = s.len().saturating_sub(KEEP);
        s.drain(..extra);
    }
    id
}

fn opened_by(id: Option<i32>) -> Opens {
    SHOWN.lock().ok().and_then(|s| s.iter().find(|(i, _)| Some(*i) == id).map(|(_, o)| o.clone())).unwrap_or(Opens::Window)
}

/// Listens for clicks. Before the first notification: earlier ones would report nothing.
pub fn setup(app: &AppHandle) {
    let a = app.clone();
    let _ = app.notification().on_action(move |did| {
        if did.action_id() != "tap" {
            return;
        }
        match opened_by(did.notification().map(|n| n.id())) {
            Opens::Window => crate::tray::show(&a),
            Opens::File(path) => crate::tray::look(&a, Some(path)),
        }
    });
}

pub fn show(app: &AppHandle, title: impl Into<String>, body: impl Into<String>, opens: Opens) {
    let _ = app.notification().builder().id(remember(opens)).title(title).body(body).show();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_click_opens_the_file_its_notification_was_about() {
        let a = remember(Opens::File("/Downloads/a.xls".into()));
        let b = remember(Opens::Window);
        assert_eq!(opened_by(Some(a)), Opens::File("/Downloads/a.xls".into()));
        assert_eq!(opened_by(Some(b)), Opens::Window);
        assert_eq!(opened_by(None), Opens::Window);
        for _ in 0..KEEP {
            remember(Opens::Window);
        }
        assert_eq!(opened_by(Some(a)), Opens::Window, "forgotten, and still brings the window up");
        assert!(SHOWN.lock().unwrap().len() <= KEEP);
    }
}
