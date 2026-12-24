//! Tray icon and the window's life: with "Canh gác" on, closing the window hides it and Genra keeps
//! guarding from the tray (menu: open, quit); with it off, closing quits as before. "Mở cùng máy"
//! starts Genra hidden at login (`--hidden`), so the guard runs without anyone opening it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, Wry};

/// The argument the login item passes: start in the tray, window hidden.
pub const HIDDEN_ARG: &str = "--hidden";
/// The login item's name (Windows Run value, macOS LaunchAgent). Never change it: the NSIS
/// uninstaller (`windows/hooks.nsh`) removes this name.
pub const LOGIN_NAME: &str = "Genra AV";

/// The tray menu's items, kept to relabel them when the window's language changes.
pub struct Items {
    menu: Menu<Wry>,
    /// "Xem 2 tệp cần xử lý", in the menu only while files wait.
    view: MenuItem<Wry>,
    /// Files waiting for the user, as the window counted them.
    waiting: Mutex<usize>,
    open: MenuItem<Wry>,
    quit: MenuItem<Wry>,
    /// The "still guarding in the tray" note was shown this session.
    told: AtomicBool,
}

fn labels(lang: &str) -> (&'static str, &'static str) {
    if lang == "en" {
        ("Open Genra AV", "Quit Genra AV")
    } else {
        ("Mở Genra AV", "Thoát Genra AV")
    }
}

fn view_label(lang: &str, n: usize) -> String {
    if lang == "en" { format!("Look at {n} file(s)") } else { format!("Xem {n} tệp cần xử lý") }
}

/// The icon with the brand's red dot at the bottom right (`assets/brand/tray-alert.svg`), and a clear
/// ring around it so that it is seen on the shield, also where macOS paints the icon in one colour.
fn with_dot(icon: &Image) -> Image<'static> {
    let (w, h) = (icon.width(), icon.height());
    let mut px = icon.rgba().to_vec();
    let r = w.min(h) as f32 * 0.24;
    let (cx, cy) = (w as f32 - r, h as f32 - r);
    for y in 0..h {
        for x in 0..w {
            let d = ((x as f32 + 0.5 - cx).powi(2) + (y as f32 + 0.5 - cy).powi(2)).sqrt();
            let i = ((y * w + x) * 4) as usize;
            if d <= r {
                px[i..i + 4].copy_from_slice(&[0xE5, 0x48, 0x4D, 0xFF]);
            } else if d <= r * 1.3 {
                px[i + 3] = 0;
            }
        }
    }
    Image::new_owned(px, w, h)
}

/// The menu bar wants a black template image that macOS tints; elsewhere the app icon.
fn icon(app: &AppHandle) -> Option<Image<'static>> {
    if cfg!(target_os = "macos") {
        Some(tauri::include_image!("icons/tray-template.png"))
    } else {
        app.default_window_icon().map(|i| i.clone().to_owned())
    }
}

/// `n` files wait for the user: the icon gets its dot, the menu a way to them, until none is left.
/// A notification is gone in seconds; this stays.
pub fn set_waiting(app: &AppHandle, n: usize) {
    let Some(items) = app.try_state::<Items>() else { return };
    let before = items.waiting.lock().map(|mut w| std::mem::replace(&mut *w, n)).unwrap_or(0);
    let lang = app.state::<crate::AppState>().lang();
    let _ = items.view.set_text(view_label(&lang, n));
    if (n > 0) == (before > 0) {
        return;
    }
    let _ = if n > 0 { items.menu.prepend(&items.view) } else { items.menu.remove(&items.view) };
    if let Some(tray) = app.tray_by_id("main") {
        let i = icon(app).map(|i| if n > 0 { with_dot(&i) } else { i });
        let _ = if cfg!(target_os = "macos") { tray.set_icon_templated(i) } else { tray.set_icon(i) };
    }
}

/// Brings the window up on what waits: the file at `path`, or the first one.
pub fn look(app: &AppHandle, path: Option<String>) {
    show(app);
    let _ = app.emit("look", path);
}

/// Shows, unminimizes and focuses the main window.
pub fn show(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

pub fn setup(app: &AppHandle) -> tauri::Result<()> {
    let (o, q) = labels("vi");
    let open = MenuItem::with_id(app, "open", o, true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", q, true, None::<&str>)?;
    let view = MenuItem::with_id(app, "view", "", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &quit])?;
    let mut b = TrayIconBuilder::with_id("main")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .tooltip("Genra AV")
        .on_menu_event(|app, e| match e.id().as_ref() {
            "open" => show(app),
            "view" => look(app, None),
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, e| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
                show(tray.app_handle());
            }
        });
    if let Some(i) = icon(app) {
        b = if cfg!(target_os = "macos") { b.icon_templated(i) } else { b.icon(i) };
    }
    b.build(app)?;
    app.manage(Items { menu, view, waiting: Mutex::new(0), open, quit, told: AtomicBool::new(false) });
    Ok(())
}

/// Relabels the tray menu in the window's language.
pub fn relabel(app: &AppHandle, lang: &str) {
    if let Some(items) = app.try_state::<Items>() {
        let (o, q) = labels(lang);
        let _ = items.open.set_text(o);
        let _ = items.quit.set_text(q);
        let n = items.waiting.lock().map(|w| *w).unwrap_or(0);
        let _ = items.view.set_text(view_label(lang, n));
    }
}

/// The window's close button: hidden to the tray while the guard is on (once per session a
/// notification says so), closed for real otherwise.
pub fn on_close(window: &tauri::Window, api: &tauri::CloseRequestApi) {
    let app = window.app_handle();
    let guarding = app.try_state::<crate::AppState>().is_some_and(|s| s.guard_on.load(Ordering::SeqCst));
    // Without a tray icon (it failed to build) a hidden window could never come back: close.
    if !guarding || app.try_state::<Items>().is_none() {
        return;
    }
    api.prevent_close();
    let _ = window.hide();
    if let Some(items) = app.try_state::<Items>()
        && !items.told.swap(true, Ordering::SeqCst) {
            let lang = app.state::<crate::AppState>().lang();
            let (title, body) = if lang == "en" {
                ("Genra AV is still guarding", "It keeps checking new files in Downloads, Zalo and USB sticks. Quit from the tray icon.")
            } else {
                ("Genra AV vẫn đang canh gác", "Genra tiếp tục kiểm tra tệp mới trong Downloads, Zalo và USB. Thoát từ biểu tượng ở khay.")
            };
            crate::notify::show(app, title, body, crate::notify::Opens::Window);
        }
}

/// Started by the login item: stay in the tray.
pub fn started_hidden() -> bool {
    std::env::args().any(|a| a == HIDDEN_ARG)
}

/// Whether the login item is there now; `None` in development builds, which never register one.
pub fn autostart_registered(app: &AppHandle) -> Result<Option<bool>, String> {
    if cfg!(debug_assertions) {
        return Ok(None);
    }
    use tauri_plugin_autostart::ManagerExt;
    app.autolaunch().is_enabled().map(Some).map_err(|e| e.to_string())
}

/// "Mở cùng máy": the OS login item follows the setting. Release builds only, so a development
/// build never registers itself.
pub fn sync_autostart(app: &AppHandle, on: bool) -> Result<bool, String> {
    if cfg!(debug_assertions) {
        return Ok(false);
    }
    use tauri_plugin_autostart::ManagerExt;
    let l = app.autolaunch();
    let now = l.is_enabled().map_err(|e| e.to_string())?;
    match (on, now) {
        (true, false) => l.enable().map_err(|e| e.to_string())?,
        (false, true) => l.disable().map_err(|e| e.to_string())?,
        _ => {}
    }
    l.is_enabled().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    #[test]
    fn labels() {
        assert_eq!(super::labels("vi"), ("Mở Genra AV", "Thoát Genra AV"));
        assert_eq!(super::labels("en").0, "Open Genra AV");
        assert_eq!(super::view_label("vi", 2), "Xem 2 tệp cần xử lý");
    }

    #[test]
    fn the_dot_is_drawn_in_its_corner_only() {
        for (w, h) in [(32u32, 32u32), (38, 44)] {
            let plain = tauri::image::Image::new_owned([10, 20, 30, 255].repeat((w * h) as usize), w, h);
            let dotted = super::with_dot(&plain);
            let at = |x: u32, y: u32| dotted.rgba()[((y * w + x) * 4) as usize..][..4].to_vec();
            assert_eq!((dotted.width(), dotted.height()), (w, h));
            assert_eq!(at(w - 6, h - 6), [0xE5, 0x48, 0x4D, 0xFF]);
            assert_eq!(at(2, 2), [10, 20, 30, 255]);
            assert!(dotted.rgba().chunks(4).any(|p| p[3] == 0), "a clear ring sets the dot off");
        }
    }
}
