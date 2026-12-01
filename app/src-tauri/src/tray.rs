//! Tray icon and its menu.

use std::thread;
use std::time::Duration;

use orchardfs_ipc::{Request, Response, VolumeState};
use tauri::image::Image;
use tauri::menu::{Menu, MenuBuilder, MenuItemBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, Wry};

use crate::ipc::{self, ServiceState, Snapshot};
use crate::theme;

const TRAY_ID: &str = "orchard";

macro_rules! tray_png {
    ($theme:literal, $size:literal) => {
        include_bytes!(concat!(
            "../icons/tray/tray-",
            $theme,
            "-taskbar-",
            $size,
            ".png"
        ))
    };
}

/// Pick the glyph for the taskbar theme at the size Windows draws tray icons
/// (16 px at 100 %, 20 at 125 %, 24 at 150 %, 32 at 200 %).
fn tray_icon(app: &AppHandle) -> Image<'static> {
    let scale = app
        .primary_monitor()
        .ok()
        .flatten()
        .map_or(1.0, |m| m.scale_factor());
    let px = (16.0 * scale).round() as u32;
    let bytes: &'static [u8] = match (theme::taskbar_is_light(), px) {
        (true, 0..=16) => tray_png!("light", "16"),
        (true, 17..=20) => tray_png!("light", "20"),
        (true, 21..=24) => tray_png!("light", "24"),
        (true, _) => tray_png!("light", "32"),
        (false, 0..=16) => tray_png!("dark", "16"),
        (false, 17..=20) => tray_png!("dark", "20"),
        (false, 21..=24) => tray_png!("dark", "24"),
        (false, _) => tray_png!("dark", "32"),
    };
    Image::from_bytes(bytes).expect("bundled tray PNG")
}

pub fn create(app: &AppHandle) -> tauri::Result<()> {
    let snap = app.state::<ipc::Service>().snapshot();
    TrayIconBuilder::with_id(TRAY_ID)
        .icon(tray_icon(app))
        .tooltip(tooltip(&snap))
        .menu(&build_menu(app, &snap)?)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| on_menu(app, event.id().as_ref()))
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                crate::show_main(tray.app_handle(), None);
            }
        })
        .build(app)?;
    Ok(())
}

/// Follow taskbar light/dark changes (Windows sends no event that Tauri exposes).
pub fn watch_taskbar_theme(app: AppHandle) {
    thread::spawn(move || {
        let mut light = theme::taskbar_is_light();
        loop {
            thread::sleep(Duration::from_secs(3));
            let now = theme::taskbar_is_light();
            if now != light {
                light = now;
                if let Some(tray) = app.tray_by_id(TRAY_ID) {
                    let _ = tray.set_icon(Some(tray_icon(&app)));
                }
            }
        }
    });
}

pub fn refresh(app: &AppHandle, snap: &Snapshot) {
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return;
    };
    if let Ok(menu) = build_menu(app, snap) {
        let _ = tray.set_menu(Some(menu));
    }
    let _ = tray.set_tooltip(Some(tooltip(snap)));
}

/// Windows menus treat `&` as a mnemonic marker.
fn label(s: &str) -> String {
    s.replace('&', "&&")
}

fn mounted(snap: &Snapshot) -> Vec<(char, String)> {
    let mut v: Vec<(char, String)> = snap
        .disks
        .iter()
        .flat_map(|d| &d.volumes)
        .filter_map(|v| match v.state {
            VolumeState::Mounted { letter } => Some((letter, v.name.clone())),
            _ => None,
        })
        .collect();
    v.sort();
    v
}

fn tooltip(snap: &Snapshot) -> String {
    match &snap.service {
        ServiceState::Connected { .. } => match mounted(snap).len() {
            0 if snap.disks.is_empty() => "Orchard: no Mac drives".into(),
            0 => "Orchard: no volumes open".into(),
            1 => "Orchard: 1 volume open".into(),
            n => format!("Orchard: {n} volumes open"),
        },
        ServiceState::Connecting => "Orchard: connecting".into(),
        ServiceState::Disconnected { .. } => "Orchard: service not running".into(),
    }
}

fn build_menu(app: &AppHandle, snap: &Snapshot) -> tauri::Result<Menu<Wry>> {
    let mut b = MenuBuilder::new(app);
    let note = |text: &str| {
        MenuItemBuilder::with_id("note", text)
            .enabled(false)
            .build(app)
    };
    match &snap.service {
        ServiceState::Connected { .. } if snap.disks.is_empty() => {
            b = b.item(&note("No Mac drives connected")?)
        }
        ServiceState::Connected { .. } => {
            let open = mounted(snap);
            for (letter, name) in &open {
                b = b.text(
                    format!("open:{letter}"),
                    label(&format!("Open {letter}: {name}")),
                );
            }
            if !open.is_empty() {
                b = b.separator();
            }
            for disk in &snap.disks {
                b = b.text(
                    format!("eject:{}", disk.id),
                    label(&format!("Eject {}", disk.model)),
                );
            }
        }
        ServiceState::Connecting => b = b.item(&note("Connecting to the Orchard service")?),
        ServiceState::Disconnected { .. } => b = b.item(&note("Orchard service isn't running")?),
    }
    b.separator()
        .text("show", "Open Orchard")
        .text("settings", "Settings")
        .separator()
        .text("quit", "Quit Orchard")
        .build()
}

fn on_menu(app: &AppHandle, id: &str) {
    match id {
        "show" => crate::show_main(app, None),
        "settings" => crate::show_main(app, Some("settings")),
        "quit" => app.exit(0),
        _ => {
            if let Some(letter) = id.strip_prefix("open:").and_then(|l| l.chars().next()) {
                let _ = crate::commands::open_drive_letter(letter);
            } else if let Some(disk_id) = id.strip_prefix("eject:") {
                eject(app.clone(), disk_id.to_string());
            }
        }
    }
}

fn eject(app: AppHandle, disk_id: String) {
    let model = app
        .state::<ipc::Service>()
        .snapshot()
        .disks
        .iter()
        .find(|d| d.id == disk_id)
        .map_or_else(|| "The drive".to_string(), |d| d.model.clone());
    tauri::async_runtime::spawn(async move {
        match ipc::request_async(Request::Eject { disk_id }).await {
            Ok(Response::Ok) => {
                ipc::refresh_disks(&app).await;
                crate::notify(
                    &app,
                    &format!("{model} can be removed"),
                    "It's safe to unplug the drive now.",
                );
            }
            Ok(other) => crate::notify(
                &app,
                &format!("Couldn't eject {model}"),
                &format!("{other:?}"),
            ),
            Err(e) => crate::notify(&app, &format!("Couldn't eject {model}"), &e.to_string()),
        }
    });
}
