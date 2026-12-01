//! Orchard tray and desktop app.

// No console window in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod ipc;
mod theme;
mod tray;

use std::sync::mpsc;

use tauri::{AppHandle, Emitter, Manager, WebviewWindowBuilder, WindowEvent};
use tauri_plugin_autostart::MacosLauncher;
use tauri_plugin_notification::NotificationExt;

const MAIN: &str = "main";
pub const EVT_NAVIGATE: &str = "orchard://navigate";

/// Show, unminimize and focus the main window; optionally switch page.
pub fn show_main(app: &AppHandle, page: Option<&str>) {
    if let Some(w) = app.get_webview_window(MAIN) {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
        if let Some(page) = page {
            let _ = w.emit(EVT_NAVIGATE, page);
        }
    }
}

pub fn notify(app: &AppHandle, title: &str, body: &str) {
    let _ = app.notification().builder().title(title).body(body).show();
}

fn create_main_window(app: &AppHandle, visible: bool) -> tauri::Result<()> {
    let mut cfg = app
        .config()
        .app
        .windows
        .iter()
        .find(|w| w.label == MAIN)
        .cloned()
        .expect("main window in tauri.conf.json");
    let mica = theme::supports_mica();
    if !mica {
        // Windows 10: no Mica, so no transparent window either.
        cfg.transparent = false;
        cfg.window_effects = None;
    }
    // Development aid for screenshots: ORCHARD_THEME=light|dark overrides the system theme.
    #[cfg(debug_assertions)]
    if let Ok(t) = std::env::var("ORCHARD_THEME") {
        cfg.theme = match t.as_str() {
            "light" => Some(tauri::Theme::Light),
            "dark" => Some(tauri::Theme::Dark),
            _ => None,
        };
    }
    let window = WebviewWindowBuilder::from_config(app, &cfg)?
        .initialization_script(format!("window.__ORCHARD__ = {{ mica: {mica} }};"))
        .build()?;
    if visible {
        window.show()?;
        window.set_focus()?;
    }
    Ok(())
}

/// Same AppUserModelID as the installer's Start-menu shortcut (and `identifier` in
/// tauri.conf.json, which the notification plugin uses), so taskbar grouping and
/// toast notifications belong to Orchard.
const AUMID: &str = "Orchard.App";

fn set_app_user_model_id() {
    let id: Vec<u16> = AUMID.encode_utf16().chain(Some(0)).collect();
    // SAFETY: NUL-terminated UTF-16 string that lives across the call.
    unsafe {
        windows_sys::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID(id.as_ptr());
    }
}

fn main() {
    set_app_user_model_id();
    let hidden = std::env::args().any(|a| a == "--hidden");
    tauri::Builder::default()
        // Must be first: a second launch only brings this one forward.
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main(app, None)
        }))
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            Some(vec!["--hidden"]),
        ))
        .plugin(tauri_plugin_notification::init())
        .invoke_handler(tauri::generate_handler![
            commands::app_info,
            commands::snapshot,
            commands::retry,
            commands::mount,
            commands::remount,
            commands::unmount,
            commands::unlock,
            commands::eject,
            commands::set_settings,
            commands::open_drive,
            commands::open_link,
            commands::autostart_enabled,
            commands::set_autostart,
        ])
        .setup(move |app| {
            let (wake_tx, wake_rx) = mpsc::channel();
            app.manage(ipc::Service::new(wake_tx));
            create_main_window(app.handle(), !hidden)?;
            tray::create(app.handle())?;
            tray::watch_taskbar_theme(app.handle().clone());
            ipc::start(app.handle().clone(), wake_rx);
            Ok(())
        })
        .on_window_event(|window, event| {
            // Closing the window keeps Orchard in the tray; "Quit Orchard" exits.
            if let WindowEvent::CloseRequested { api, .. } = event {
                if window.label() == MAIN {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("Orchard failed to start");
}
