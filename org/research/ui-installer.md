# Research: Windows UI, service, installer, signing, CI (2026-11-30)

Source: Lead Researcher (Windows UX) report. Citations inline.

## Recommendation

- UI + tray: Tauri 2.12.x (`tray-icon`), plugins autostart, notification, single-instance, updater 2.10.1; `windowEffects: ["mica"]`. Fallback: Slint 1.17.
- Service: separate LocalSystem binary, `windows-service` 0.8.1. Disk arrival via `CM_Register_Notification` (`windows` crate, `Win32_Devices_DeviceAndDriverInstallation`); enumerate existing disks with `CM_Get_Device_Interface_List`. IPC: named pipe with explicit DACL.
- Installer: `tauri build --no-bundle`; own WiX v6 MSI (ServiceInstall/ServiceControl, DriveIcons cleanup, Start-menu shortcut with AUMID) wrapped in a WiX Burn bundle chaining the WinFsp 2.1 MSI.
- Signing: apply to SignPath Foundation (free OSS). Paid fallback: Azure Artifact Signing (individuals US/Canada only).
- CI: `runs-on: windows-2025`.

## Key findings

- `windows-service` has no `DeviceEvent` control; use `CM_Register_Notification` (no window/service handle needed; does not report existing devices; no blocking I/O in callback). https://learn.microsoft.com/en-us/windows/win32/api/cfgmgr32/nf-cfgmgr32-cm_register_notification
- Default pipe DACL grants Everyone/Anonymous read. Set SDDL: SYSTEM + Administrators full, Interactive Users read/write; `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`. https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights
- Drive icon/label: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons\<Letter>\DefaultIcon|DefaultLabel`; service writes on mount, deletes on unmount. https://learn.microsoft.com/en-us/windows/win32/shell/how-to-assign-a-custom-icon-and-label-to-a-drive-letter
- Safe removal: open raw disk handle blocks "Safely Remove Hardware". Register `CM_NOTIFY_FILTER_TYPE_DEVICEHANDLE`; on `DEVICEQUERYREMOVE` unmount + close handle. https://learn.microsoft.com/en-us/windows-hardware/drivers/install/registering-for-notification-of-device-interface-arrival-and-device-removal
- Tray "Eject X:" menu item is the cheap eject. Windows 11 context menu (IExplorerCommand + signed sparse package) deferred.
- Tauri MSI bundler uses WiX v3 (end of support). WiX v6 supported until 2027-02-05. https://docs.firegiant.com/wix/
- Unsigned builds: SmartScreen warnings; Smart App Control blocks unsigned files without reputation. https://learn.microsoft.com/windows/apps/package-and-deploy/smartscreen-reputation
- `windows-latest` = windows-2025 with VS 2026 since mid-2026. https://github.blog/changelog/2026-05-14-github-actions-upcoming-image-migrations

## Gaps

- Tauri updater with a hand-built MSI: unverified, test it.
- `tauri-plugin-autostart` Windows mechanism undocumented.
