// Orchard frontend. Plain JS, no build step. Talks to the Rust side through
// window.__TAURI__ (withGlobalTauri). All text from the service goes in via
// textContent, never innerHTML.
// @ts-check
"use strict";

const tauri = /** @type {any} */ (window).__TAURI__;
const invoke = tauri.core.invoke;
const listen = tauri.event.listen;

/** @type {{snapshot: any, page: string, busy: Set<string>, saving: Set<string>, notices: any[], autostart: boolean|null, version: string, connectingSince: number}} */
const state = {
  snapshot: { service: { state: "connecting" }, disks: [], settings: null },
  page: location.hash === "#settings" ? "settings" : "drives",
  busy: new Set(),
  // Busy keys of unmounts and ejects that flush writable volumes ("Saving changes…").
  saving: new Set(),
  notices: [],
  autostart: null,
  version: "",
  connectingSince: Date.now(),
};

// ------------------------------------------------------------------ helpers

/**
 * Tiny element builder.
 * @param {string} tag
 * @param {Record<string, any>|null} [attrs]
 * @param {...any} children
 */
function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "style") for (const [p, val] of Object.entries(v)) el.style.setProperty(p, String(val));
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

/** Segoe Fluent Icons glyph. */
const glyph = (/** @type {string} */ cp, cls = "") => h("span", { class: `glyph ${cls}`, "aria-hidden": "true" }, cp);

const G = {
  drive: "", usb: "", lock: "", warning: "", eject: "",
  open: "", close: "", error: "", check: "", info: "",
  settings: "", folder: "", sync: "", bell: "", power: "", eye: "", eyeOff: "",
};

const sizeFmt = new Intl.NumberFormat(undefined, { maximumSignificantDigits: 3 });
/** Bytes as File Explorer shows them: binary units, three significant digits. */
function formatSize(/** @type {number} */ bytes) {
  const units = ["bytes", "KB", "MB", "GB", "TB", "PB"];
  let v = bytes;
  let i = 0;
  while (v >= 1000 && i < units.length - 1) { v /= 1024; i++; }
  return `${sizeFmt.format(v)} ${units[i]}`;
}

const FS_NAMES = { apfs: "APFS", hfs_plus: "Mac OS Extended", hfsx: "Mac OS Extended (Case-sensitive)" };

function announce(/** @type {string} */ text) {
  const el = /** @type {HTMLElement} */ (document.getElementById("announcer"));
  el.textContent = "";
  setTimeout(() => { el.textContent = text; }, 50);
}

function addNotice(/** @type {"error"|"success"|"warning"} */ kind, /** @type {string} */ text) {
  state.notices = [{ id: Date.now() + Math.random(), kind, text }, ...state.notices].slice(0, 3);
  announce(text);
  render();
}

/** Volume name lookup for messages. */
function findVolume(/** @type {string} */ id) {
  for (const d of state.snapshot.disks) for (const v of d.volumes) if (v.id === id) return v;
  return null;
}

function findDiskOf(/** @type {string} */ volumeId) {
  return state.snapshot.disks.find((/** @type {any} */ d) => d.volumes.some((/** @type {any} */ v) => v.id === volumeId)) || null;
}

/** Edit glyph, for everything about write access. */
const GLYPH_EDIT = "";

/** The service setting that makes write access available at all. */
const writingAllowed = () => !!(state.snapshot.settings && state.snapshot.settings.allow_writing === true);

/** Mounted with write access. */
const isWritable = (/** @type {any} */ v) => v.state.state === "mounted" && v.writable === true;

/** Focus a control by its data-key, if it is on the page. */
function focusKey(/** @type {string} */ key) {
  const el = /** @type {HTMLElement|null} */ (document.querySelector(`[data-key="${CSS.escape(key)}"]`));
  if (el) el.focus();
  return !!el;
}

// ------------------------------------------------------------------ actions

/**
 * Run a service command with a busy flag on `key`.
 * @param {string} key @param {string} cmd @param {any} args @param {(result: any) => string} done
 */
async function act(key, cmd, args, done) {
  if (state.busy.has(key)) return;
  state.busy.add(key);
  render();
  try {
    const result = await invoke(cmd, args);
    const text = done(result);
    if (text) announce(text);
    return true;
  } catch (e) {
    addNotice("error", errorText(e));
    return false;
  } finally {
    state.busy.delete(key);
    render();
  }
}

function errorText(/** @type {any} */ e) {
  if (e && typeof e === "object" && "message" in e) return e.message;
  return String(e);
}

const mounted = (/** @type {any} */ v) => {
  const now = findVolume(v.id);
  return now && now.state.state === "mounted" ? `${v.name} mounted at ${now.state.letter}:` : `${v.name} mounted`;
};

const mount = (/** @type {any} */ v) =>
  act(`mount:${v.id}`, "mount", { volumeId: v.id, writable: false }, () => mounted(v));

/** Run an unmount or eject; when it flushes writable volumes, remember that
 * for the busy label, because the volumes stop being writable before it ends. */
async function actSaving(/** @type {string} */ key, /** @type {boolean} */ saving, /** @type {string} */ name,
  /** @type {string} */ cmd, /** @type {any} */ args, /** @type {(result: any) => string} */ done) {
  if (state.busy.has(key)) return false;
  if (saving) { state.saving.add(key); announce(`Saving changes to ${name}`); }
  try { return await act(key, cmd, args, done); } finally { state.saving.delete(key); render(); }
}

const unmount = (/** @type {any} */ v) => {
  const saving = isWritable(v);
  return actSaving(`unmount:${v.id}`, saving, v.name, "unmount", { volumeId: v.id }, () =>
    saving ? `Changes saved. ${v.name} unmounted` : `${v.name} unmounted`);
};

/** The service releases the disk, then the app asks Windows to eject it; the
 * command returns the text to show, or fails with the reason Windows gave.
 * A disk with writable volumes first flushes them: the button says so. */
async function eject(/** @type {any} */ d) {
  const saving = d.volumes.some(isWritable);
  let text = "";
  const ok = await actSaving(`eject:${d.id}`, saving, d.model, "eject", { diskId: d.id }, (/** @type {any} */ r) => {
    text = typeof r === "string" && r ? r : `${d.model} was released.`;
    return "";
  });
  if (ok) addNotice("success", saving ? `Changes saved. ${text}` : text);
}

/** Ask, then mount writable (unmounted volume) or remount writable (read-only mounted volume). */
async function requestWriteAccess(/** @type {any} */ v) {
  const remount = v.state.state === "mounted";
  const key = remount ? `remount:${v.id}` : `mountw:${v.id}`;
  const ok = await askConfirm(volumeConsent(v, remount), key);
  if (!ok) return;
  const done = remount
    ? await act(key, "remount", { volumeId: v.id, writable: true }, () => `${v.name} remounted with write access`)
    : await act(key, "mount", { volumeId: v.id, writable: true }, () => `${mounted(v)} with write access`);
  if (done) focusKey(`open:${v.id}`);
}

const openDrive = (/** @type {string} */ letter) =>
  invoke("open_drive", { letter }).catch((/** @type {any} */ e) => addNotice("error", errorText(e)));

const openLink = (/** @type {string} */ target) =>
  invoke("open_link", { target }).catch((/** @type {any} */ e) => addNotice("error", errorText(e)));

async function setSetting(/** @type {string} */ key, /** @type {boolean} */ value) {
  const current = state.snapshot.settings;
  if (!current) return;
  const next = { ...current, [key]: value };
  state.snapshot = { ...state.snapshot, settings: next };
  render();
  try {
    await invoke("set_settings", { settings: next });
    return true;
  } catch (e) {
    state.snapshot = { ...state.snapshot, settings: current };
    addNotice("error", `Couldn't save the setting. ${errorText(e)}`);
    return false;
  }
}

/** Set once the user has confirmed the write-access risks; the warning then
 * does not come back each time the setting is turned on. */
const WRITE_ACK_KEY = "orchard.writeRisksAcknowledged";

function writeRisksAcknowledged() {
  try { return localStorage.getItem(WRITE_ACK_KEY) === "1"; } catch { return false; }
}

async function setAllowWriting(/** @type {boolean} */ on) {
  if (!on) return setSetting("allow_writing", false);
  if (!writeRisksAcknowledged()) {
    render(); // Keep the switch off while the dialog is open.
    if (!(await askConfirm(writingConsent(), "sw-allow_writing"))) return;
    try { localStorage.setItem(WRITE_ACK_KEY, "1"); } catch { /* asked again next time */ }
  }
  if (await setSetting("allow_writing", true)) announce("Writing to Mac drives is allowed");
}

async function setAutostart(/** @type {boolean} */ enabled) {
  const before = state.autostart;
  state.autostart = enabled;
  render();
  try {
    state.autostart = await invoke("set_autostart", { enabled });
  } catch (e) {
    state.autostart = before;
    addNotice("error", errorText(e));
  }
  render();
}

// ------------------------------------------------------------ unlock dialog

/** The volume the unlock dialog is for. The password lives only in the input element. */
let unlockVolume = /** @type {any} */ (null);

function unlockEls() {
  const $ = (/** @type {string} */ id) => /** @type {any} */ (document.getElementById(id));
  return {
    dialog: /** @type {HTMLDialogElement} */ ($("unlock")), title: $("unlock-title"), input: $("unlock-password"),
    reveal: $("unlock-reveal"), error: $("unlock-error"), ok: $("unlock-ok"), cancel: $("unlock-cancel"),
  };
}

function openUnlock(/** @type {any} */ v) {
  const el = unlockEls();
  unlockVolume = v;
  el.title.textContent = `Unlock ${v.name}`;
  el.input.value = "";
  el.input.type = "password";
  el.reveal.setAttribute("aria-pressed", "false");
  el.reveal.setAttribute("aria-label", "Show password");
  el.reveal.firstElementChild.textContent = G.eye;
  setUnlockError("");
  setUnlockBusy(false);
  el.dialog.showModal();
  el.input.focus();
}

/** Close and clear the dialog, then return focus to the volume's row. */
function closeUnlock() {
  const el = unlockEls();
  const v = unlockVolume;
  el.input.value = "";
  el.input.type = "password";
  unlockVolume = null;
  if (el.dialog.open) el.dialog.close();
  if (!v) return;
  const back = document.querySelector(`[data-key="${CSS.escape(`unlock:${v.id}`)}"]`)
    || document.querySelector(`[data-key="${CSS.escape(`open:${v.id}`)}"]`);
  if (back) /** @type {HTMLElement} */ (back).focus();
}

function setUnlockError(/** @type {string} */ text) {
  const el = unlockEls();
  el.error.textContent = text;
  el.error.hidden = !text;
  el.input.setAttribute("aria-invalid", text ? "true" : "false");
}

function setUnlockBusy(/** @type {boolean} */ busy) {
  const el = unlockEls();
  el.ok.disabled = busy || !el.input.value;
  el.ok.setAttribute("aria-busy", busy ? "true" : "false");
  el.ok.lastChild.textContent = busy ? "Unlocking…" : "Unlock";
  el.input.readOnly = busy;
}

async function submitUnlock() {
  const el = unlockEls();
  const v = unlockVolume;
  if (!v || !el.input.value) return;
  setUnlockError("");
  setUnlockBusy(true);
  try {
    await invoke("unlock", { volumeId: v.id, password: el.input.value });
    closeUnlock();
    const now = findVolume(v.id);
    announce(now && now.state.state === "mounted" ? `${v.name} unlocked and mounted at ${now.state.letter}:` : `${v.name} unlocked`);
  } catch (e) {
    setUnlockBusy(false);
    const err = /** @type {any} */ (e);
    if (err && err.kind === "wrong_password") {
      el.input.select();
      setUnlockError("Wrong password. Try again.");
    } else {
      setUnlockError(errorText(e));
    }
    el.input.focus();
  }
}

function initUnlockDialog() {
  const el = unlockEls();
  el.input.addEventListener("input", () => { setUnlockError(""); setUnlockBusy(false); });
  el.reveal.addEventListener("click", () => {
    const show = el.input.type === "password";
    el.input.type = show ? "text" : "password";
    el.reveal.setAttribute("aria-pressed", String(show));
    el.reveal.setAttribute("aria-label", show ? "Hide password" : "Show password");
    el.reveal.firstElementChild.textContent = show ? G.eyeOff : G.eye;
    el.input.focus();
  });
  el.dialog.addEventListener("submit", (e) => { e.preventDefault(); submitUnlock(); });
  el.cancel.addEventListener("click", closeUnlock);
  el.dialog.addEventListener("cancel", (e) => { e.preventDefault(); closeUnlock(); });
}

// ------------------------------------------------------ confirmation dialog

/** @typedef {{title: string, body: Node[], ok: string, ack?: string}} Consent */

/** The open confirmation: how to answer it and where focus goes back to. */
let confirmOpen = /** @type {{resolve: (ok: boolean) => void, returnKey: string}|null} */ (null);

function confirmEls() {
  const $ = (/** @type {string} */ id) => /** @type {any} */ (document.getElementById(id));
  return {
    dialog: /** @type {HTMLDialogElement} */ ($("confirm")), title: $("confirm-title"), body: $("confirm-body"),
    ackRow: $("confirm-ack-row"), ack: $("confirm-ack"), ackLabel: $("confirm-ack-label"),
    ok: $("confirm-ok"), cancel: $("confirm-cancel"),
  };
}

/** Show a confirmation. Resolves true only on the primary button, after any
 * required "I understand" box is checked. Focus starts on the safe choice. */
function askConfirm(/** @type {Consent} */ c, /** @type {string} */ returnKey) {
  if (confirmOpen) return Promise.resolve(false);
  const el = confirmEls();
  el.title.textContent = c.title;
  el.body.replaceChildren(...c.body);
  el.ackRow.hidden = !c.ack;
  el.ackLabel.textContent = c.ack || "";
  el.ack.checked = false;
  el.ok.textContent = c.ok;
  el.ok.disabled = !!c.ack;
  return new Promise((resolve) => {
    confirmOpen = { resolve, returnKey };
    el.dialog.showModal();
    (c.ack ? el.ack : el.cancel).focus();
  });
}

function closeConfirm(/** @type {boolean} */ ok) {
  const el = confirmEls();
  const open = confirmOpen;
  confirmOpen = null;
  if (el.dialog.open) el.dialog.close();
  if (!open) return;
  // The page may have re-rendered behind the dialog: find the control again.
  focusKey(open.returnKey);
  open.resolve(ok);
}

function initConfirmDialog() {
  const el = confirmEls();
  el.ack.addEventListener("change", () => { el.ok.disabled = !el.ack.checked; });
  el.dialog.addEventListener("submit", (e) => {
    e.preventDefault();
    if (!el.ok.disabled) closeConfirm(true);
  });
  el.cancel.addEventListener("click", () => closeConfirm(false));
  el.dialog.addEventListener("cancel", (e) => { e.preventDefault(); closeConfirm(false); });
}

const callout = (/** @type {string} */ strong, /** @type {string} */ text) =>
  h("div", { class: "callout" }, glyph(G.warning), h("p", null, h("strong", null, strong), text));

/** Turning on "Allow writing" the first time. */
function writingConsent() {
  return /** @type {Consent} */ ({
    title: "Allow writing to Mac drives?",
    body: [
      h("p", null, "Writing is experimental. If something goes wrong, a drive can be damaged so that a Mac can't open it, and files on it can be lost."),
      callout("Back up your drive first.", "Copy the files you care about to another drive before you change anything on a Mac drive."),
      h("p", null, "Drives still open read-only. You choose write access for each drive, and you eject it in Orchard before you unplug it."),
      h("button", { class: "link-btn", type: "button", "data-key": "link-writing", onclick: () => openLink("writing") },
        "Read about writing to Mac drives"),
    ],
    ack: "I understand the risks",
    ok: "Allow writing",
  });
}

/** Write access for one volume. */
function volumeConsent(/** @type {any} */ v, /** @type {boolean} */ remount) {
  const disk = findDiskOf(v.id);
  const where = disk ? `${v.name} (${disk.model})` : v.name;
  const letter = remount ? `${v.state.letter}:` : "";
  return /** @type {Consent} */ ({
    title: remount ? `Remount ${v.name} writable?` : `Mount ${v.name} with write access?`,
    body: [
      h("p", null, `Orchard will be able to change, add and delete files on ${where}. Writing is experimental.`),
      callout("Back up this drive first.", "If something goes wrong, files on it can be lost."),
      remount ? h("p", null, `Orchard unmounts ${letter} and mounts it again with write access. Close any files that are open from ${letter} first.`) : null,
      h("p", null, "Eject the drive in Orchard before you unplug it, so that your changes are saved."),
    ].filter(Boolean),
    ok: remount ? "Remount writable" : "Mount with write access",
  });
}

// ------------------------------------------------------------------ views

function button(/** @type {{label: string, busyLabel?: string, key: string, accent?: boolean, icon?: string, aria?: string, spinner?: boolean, onclick: () => void}} */ o) {
  const busy = state.busy.has(o.key);
  const lead = busy && o.spinner ? h("span", { class: "ring small", "aria-hidden": "true" }) : o.icon ? glyph(o.icon) : null;
  return h("button", {
    class: `btn${o.accent ? " accent" : ""}`,
    type: "button",
    "data-key": o.key,
    "aria-label": o.aria,
    "aria-busy": busy ? "true" : null,
    disabled: busy,
    onclick: o.onclick,
  }, lead, busy && o.busyLabel ? o.busyLabel : o.label);
}

/** Read-only / Writable, on every mounted volume. Text and glyph, not colour alone. */
function accessBadge(/** @type {any} */ v) {
  if (isWritable(v)) return h("span", { class: "badge writable" }, glyph(GLYPH_EDIT), "Writable");
  return h("span", { class: "badge", title: v.write_refusal ? `Can't write: ${v.write_refusal}` : null }, "Read-only");
}

/** Under the volume: why it can't be written, or the action that makes it writable.
 * Shown only while writing is allowed in Settings. */
function writeLine(/** @type {any} */ v) {
  const s = v.state.state;
  if (!writingAllowed() || !["mounted", "unmounted", "locked"].includes(s) || isWritable(v)) return null;
  if (v.write_refusal) {
    return h("p", { class: "caption write-note" }, glyph(G.info), h("span", null, `Can't write: ${v.write_refusal}`));
  }
  if (s === "locked") return null;
  const remount = s === "mounted";
  const key = remount ? `remount:${v.id}` : `mountw:${v.id}`;
  const busy = state.busy.has(key);
  const label = busy ? (remount ? "Remounting…" : "Mounting…") : remount ? "Remount writable…" : "Mount with write access…";
  return h("div", { class: "vol-write" },
    h("button", {
      class: "link-btn", type: "button", "data-key": key,
      "aria-label": busy ? null : remount ? `Remount ${v.name} writable` : `Mount ${v.name} with write access`,
      "aria-busy": busy ? "true" : null, disabled: busy || state.busy.has(`mount:${v.id}`) || state.busy.has(`unmount:${v.id}`),
      onclick: () => requestWriteAccess(v),
    }, glyph(GLYPH_EDIT), h("span", { class: "label" }, label)));
}

function infobars() {
  if (!state.notices.length) return null;
  const icons = { error: G.error, success: G.check, warning: G.warning };
  return h("div", { class: "infobars" }, state.notices.map((n) =>
    h("div", { class: `infobar ${n.kind}`, role: n.kind === "error" ? "alert" : "status" },
      glyph(icons[n.kind], "infobar-icon"),
      h("p", { class: "infobar-text" }, n.text),
      h("button", {
        class: "infobar-close", type: "button", "aria-label": "Dismiss", "data-key": `dismiss:${n.id}`,
        onclick: () => { state.notices = state.notices.filter((x) => x !== n); render(); },
      }, glyph(G.close)))));
}

function volumeRow(/** @type {any} */ v) {
  const s = v.state;
  const mounted = s.state === "mounted";
  const used = v.size_bytes > 0 ? Math.min(1, Math.max(0, (v.size_bytes - v.free_bytes) / v.size_bytes)) : 0;
  const fs = FS_NAMES[/** @type {keyof typeof FS_NAMES} */ (v.fs)] || v.fs;

  let tile, stateLine, actions = [];
  if (mounted) {
    tile = h("div", { class: "tile mounted", "aria-hidden": "true" }, `${s.letter}:`);
    stateLine = h("span", { class: "state-group" },
      h("span", { class: "state-text mounted" }, `Mounted at ${s.letter}:`), accessBadge(v));
    const saving = state.saving.has(`unmount:${v.id}`);
    actions = [
      button({ label: "Open in Explorer", key: `open:${v.id}`, accent: true, aria: `Open ${v.name} (${s.letter}:) in File Explorer`, onclick: () => openDrive(s.letter) }),
      button({ label: "Unmount", busyLabel: saving ? "Saving changes…" : "Unmounting…", spinner: saving, key: `unmount:${v.id}`, aria: `Unmount ${v.name}`, onclick: () => unmount(v) }),
    ];
  } else if (s.state === "locked") {
    tile = h("div", { class: "tile locked", "aria-hidden": "true" }, glyph(G.lock));
    stateLine = h("span", { class: "state-text" }, "Locked (encrypted)");
    actions = [button({ label: "Unlock…", key: `unlock:${v.id}`, accent: true, aria: `Unlock ${v.name}`, onclick: () => openUnlock(v) })];
  } else if (s.state === "unavailable") {
    tile = h("div", { class: "tile unavailable", "aria-hidden": "true" }, glyph(v.encrypted ? G.lock : G.warning));
    stateLine = h("span", { class: "state-text" }, "Unavailable");
  } else {
    tile = h("div", { class: "tile", "aria-hidden": "true" }, glyph(G.drive));
    stateLine = h("span", { class: "state-text" }, "Not mounted");
    actions = [button({ label: "Mount", busyLabel: "Mounting…", key: `mount:${v.id}`, accent: true, aria: `Mount ${v.name}`, onclick: () => mount(v) })];
  }

  const reason = s.state === "unavailable" ? s.reason : null;
  const usage = (mounted || s.state === "unmounted")
    ? h("span", { class: "usage" },
        h("span", {
          class: `bar${used >= 0.9 ? " full" : ""}`, role: "meter", "aria-label": `${v.name} space used`,
          "aria-valuemin": "0", "aria-valuemax": "100", "aria-valuenow": String(Math.round(used * 100)),
          "aria-valuetext": `${formatSize(v.free_bytes)} free of ${formatSize(v.size_bytes)}`,
        }, h("span", { class: "bar-fill", style: { "--used": used.toFixed(4) } })),
        h("span", { class: "caption" }, `${formatSize(v.free_bytes)} free of ${formatSize(v.size_bytes)}`))
    : h("span", { class: "caption" }, formatSize(v.size_bytes));

  return h("li", { class: "volume", "aria-label": `${v.name}, ${fs}` },
    tile,
    h("div", { class: "vol-info" },
      h("div", { class: "vol-line" }, h("span", { class: "vol-name" }, v.name), h("span", { class: "vol-fs" }, fs)),
      h("div", { class: "vol-state" }, stateLine, usage),
      reason ? h("p", { class: "caption reason" }, reason) : null,
      writeLine(v)),
    actions.length ? h("div", { class: "vol-actions" }, actions) : null);
}

function diskCard(/** @type {any} */ d) {
  const kind = d.number === null ? "disk image" : d.removable ? "external drive" : "internal drive";
  const headingId = `disk-${d.id.replace(/[^a-z0-9]/gi, "-")}`;
  return h("section", { class: "disk", "aria-labelledby": headingId },
    h("div", { class: "disk-head" },
      h("img", { src: "img/drive-32.png", srcset: "img/drive-32.png 1x, img/drive-64.png 2x", alt: "" }),
      h("div", { class: "disk-title" },
        h("h2", { class: "disk-name", id: headingId }, d.model),
        h("p", { class: "caption" }, `${formatSize(d.size_bytes)} ${kind}`)),
      ejectButton(d)),
    h("ul", { class: "volumes" }, d.volumes.map(volumeRow)));
}

function ejectButton(/** @type {any} */ d) {
  const key = `eject:${d.id}`;
  const saving = state.saving.has(key);
  return button({
    label: "Eject", busyLabel: saving ? "Saving changes…" : "Ejecting…", spinner: saving,
    key, icon: G.eject, aria: `Eject ${d.model}`, onclick: () => eject(d),
  });
}

const ART_DRIVE = `<svg viewBox="0 0 200 120" aria-hidden="true">
  <rect class="art-fill art-line" x="12" y="44" width="132" height="60" rx="8" stroke-width="2"/>
  <g transform="translate(26 56)"><path class="art-sprout" d="M25,0 H36 V11 A25,25 0 0 1 11,36 H0 V25 A25,25 0 0 1 25,0 Z" clip-path="url(#u)"/>
  <path class="art-grove" d="M25,0 H36 V11 A25,25 0 0 1 11,36 H0 V25 A25,25 0 0 1 25,0 Z" clip-path="url(#d)"/></g>
  <defs><clipPath id="u"><polygon points="0,0 36,0 0,36"/></clipPath><clipPath id="d"><polygon points="36,0 36,36 0,36"/></clipPath></defs>
  <rect class="art-line" x="112" y="86" width="18" height="5" rx="2.5" stroke-width="2" fill="none"/>
  <path class="art-line" d="M144 74 H158" stroke-width="2" fill="none" stroke-dasharray="3 4"/>
  <rect class="art-fill art-line" x="160" y="64" width="20" height="20" rx="3" stroke-width="2"/>
  <path class="art-line" d="M180 74 H196" stroke-width="2" fill="none"/>
</svg>`;

const ART_UNPLUGGED = `<svg viewBox="0 0 200 120" aria-hidden="true">
  <path class="art-line" d="M4 60 H52" stroke-width="2" fill="none"/>
  <rect class="art-fill art-line" x="52" y="44" width="34" height="32" rx="5" stroke-width="2"/>
  <path class="art-line" d="M86 52 H100 M86 68 H100" stroke-width="2" fill="none"/>
  <path class="art-dim" d="M112 40 L120 50 M124 36 L124 48 M136 40 L128 50 M112 80 L120 70 M124 84 L124 72 M136 80 L128 70" stroke-width="2" fill="none" stroke-linecap="round"/>
  <rect class="art-fill art-line" x="140" y="44" width="34" height="32" rx="5" stroke-width="2"/>
  <path class="art-line" d="M174 60 H196" stroke-width="2" fill="none"/>
</svg>`;

/** Parse one of the fixed, app-authored SVG strings above. */
function art(/** @type {string} */ svg) {
  const t = document.createElement("template");
  t.innerHTML = svg;
  return t.content.firstElementChild;
}

function drivesPage() {
  const svc = state.snapshot.service;
  const page = [h("h1", { class: "page-title" }, "Drives"), infobars()];

  if (svc.state === "disconnected") {
    const secs = Math.max(1, Math.round(svc.retry_in_ms / 1000));
    const generic = svc.message === "The Orchard service isn't running." || svc.message === "The Orchard service stopped.";
    page.push(h("div", { class: "state-page" },
      art(ART_UNPLUGGED),
      h("h2", null, "Orchard service isn't running"),
      h("p", null, "The service finds Mac drives and opens them in File Explorer. Orchard keeps trying to reach it."),
      generic ? null : h("p", { class: "detail" }, svc.message),
      button({ label: "Retry", key: "retry", accent: true, onclick: () => { invoke("retry"); announce("Trying again"); } }),
      h("p", { class: "caption" }, `Next automatic try within ${secs} ${secs === 1 ? "second" : "seconds"}.`)));
    return page;
  }

  if (svc.state === "connecting") {
    page.push(h("div", { class: "state-page fade-in delay", role: "status" },
      h("div", { class: "ring", "aria-hidden": "true" }),
      h("p", null, "Connecting to the Orchard service")));
    return page;
  }

  const disks = state.snapshot.disks;
  if (!disks.length) {
    const auto = state.snapshot.settings ? state.snapshot.settings.auto_mount : true;
    page.push(h("div", { class: "state-page" },
      art(ART_DRIVE),
      h("h2", null, "Plug in a Mac drive"),
      h("p", null, auto
        ? "Drives formatted on a Mac (APFS or Mac OS Extended) appear here and in File Explorer as soon as you connect them."
        : "Drives formatted on a Mac (APFS or Mac OS Extended) appear here when you connect them. Select Mount to open one in File Explorer.")));
    return page;
  }

  page.push(h("div", { class: "disks" }, disks.map(diskCard)));
  return page;
}

function toggleCard(/** @type {{icon: string, title: string, desc: string, checked: boolean, disabled?: boolean, key: string, onchange: (v: boolean) => void}} */ o) {
  const id = `sw-${o.key}`;
  const descId = `${id}-desc`;
  return h("div", { class: `card${o.disabled ? " disabled" : ""}` },
    glyph(o.icon),
    h("div", { class: "card-text" },
      h("label", { for: id }, o.title),
      h("p", { class: "caption", id: descId }, o.desc)),
    h("label", { class: "switch" },
      h("input", {
        type: "checkbox", role: "switch", id, "data-key": id, "aria-describedby": descId,
        checked: o.checked, disabled: o.disabled,
        onchange: (/** @type {Event} */ e) => o.onchange(/** @type {HTMLInputElement} */ (e.target).checked),
      }),
      h("span", { class: "switch-state", "aria-hidden": "true" }, o.checked ? "On" : "Off")));
}

function settingsPage() {
  const svc = state.snapshot.service;
  const s = state.snapshot.settings;
  const connected = svc.state === "connected" && s;
  const val = (/** @type {string} */ k, /** @type {boolean} */ dflt) => (s ? s[k] : dflt);
  const linkBtn = (/** @type {string} */ label, /** @type {string} */ target) =>
    h("button", { class: "link-btn", type: "button", "data-key": `link-${target}`, onclick: () => openLink(target) }, label);

  return [
    h("h1", { class: "page-title" }, "Settings"),
    infobars(),
    h("h2", { class: "section-title" }, "Drives"),
    connected ? null : h("p", { class: "note" }, "These settings are saved by the Orchard service. Start the service to change them."),
    h("div", { class: "cards" },
      toggleCard({
        icon: G.drive, key: "auto_mount", title: "Mount drives automatically",
        desc: "Open Mac drives in File Explorer as soon as you plug them in.",
        checked: val("auto_mount", true), disabled: !connected, onchange: (v) => setSetting("auto_mount", v),
      }),
      toggleCard({
        icon: G.eye, key: "show_hidden_files", title: "Show hidden Mac files",
        desc: "Show files that macOS hides, such as .DS_Store and .Spotlight-V100.",
        checked: val("show_hidden_files", false), disabled: !connected, onchange: (v) => setSetting("show_hidden_files", v),
      }),
      toggleCard({
        icon: G.bell, key: "notify_on_mount", title: "Notify me when a drive is ready",
        desc: "Show a notification with the drive letter when a volume is mounted.",
        checked: val("notify_on_mount", true), disabled: !connected, onchange: (v) => setSetting("notify_on_mount", v),
      })),
    h("h2", { class: "section-title" }, "Writing"),
    h("div", { class: "cards" },
      toggleCard({
        icon: GLYPH_EDIT, key: "allow_writing", title: "Allow writing to Mac drives (experimental)",
        desc: "Drives open read-only. Turn this on to choose write access for a drive. Back up the drive first.",
        checked: val("allow_writing", false) === true, disabled: !connected, onchange: setAllowWriting,
      })),
    h("h2", { class: "section-title" }, "Startup"),
    h("div", { class: "cards" },
      toggleCard({
        icon: G.power, key: "autostart", title: "Start Orchard at sign-in",
        desc: "Orchard starts in the notification area, ready for your drives.",
        checked: !!state.autostart, disabled: state.autostart === null, onchange: setAutostart,
      })),
    h("h2", { class: "section-title" }, "About"),
    h("div", { class: "cards" },
      h("div", { class: "card about" },
        h("img", { src: "img/mark.svg", alt: "" }),
        h("div", { class: "card-text" },
          h("h3", null, "Orchard"),
          h("p", { class: "tagline" }, "Mac drives, at home on Windows."),
          h("dl", null,
            h("dt", null, "Version"), h("dd", null, state.version || "unknown"),
            h("dt", null, "Service"), h("dd", null, svc.state === "connected" ? svc.version : "Not running"),
            h("dt", null, "License"), h("dd", null, "GPL-3.0-or-later")),
          h("div", { class: "links" },
            linkBtn("Source code", "source"),
            linkBtn("Report a problem", "issues"),
            linkBtn("License text", "license")))),
      h("div", { class: "card legal" },
        h("div", { class: "card-text legal" },
          h("p", null, "Orchard uses ",
            h("button", { class: "link-btn", type: "button", "data-key": "link-winfsp", onclick: () => openLink("winfsp") },
              "WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos"), "."),
          h("p", null, "Orchard is not affiliated with Apple Inc. Mac, APFS and macOS are trademarks of Apple Inc."))))
  ];
}

function navStatus() {
  const el = /** @type {HTMLElement} */ (document.getElementById("nav-status"));
  const svc = state.snapshot.service;
  const [cls, text] = svc.state === "connected" ? ["ok", "Service running"]
    : svc.state === "connecting" ? ["", "Connecting"] : ["down", "Service not running"];
  el.className = `nav-status ${cls}`;
  el.replaceChildren(h("span", { class: "dot", "aria-hidden": "true" }), h("span", { class: "label" }, text));
  el.title = svc.state === "connected" ? `Orchard service ${svc.version}` : text;
}

// ------------------------------------------------------------------ render

function render() {
  // Keep keyboard focus on the same control across re-renders.
  const active = /** @type {HTMLElement|null} */ (document.activeElement);
  const key = active && active.dataset ? active.dataset.key : null;

  for (const a of document.querySelectorAll(".nav-item")) {
    const el = /** @type {HTMLElement} */ (a);
    if (el.dataset.page === state.page) el.setAttribute("aria-current", "page");
    else el.removeAttribute("aria-current");
  }
  navStatus();
  const page = /** @type {HTMLElement} */ (document.getElementById("page"));
  page.replaceChildren(...(state.page === "settings" ? settingsPage() : drivesPage()).filter(Boolean));

  if (key) {
    const again = /** @type {HTMLElement|null} */ (document.querySelector(`[data-key="${CSS.escape(key)}"]`));
    if (again) again.focus({ preventScroll: true });
  }
}

function go(/** @type {string} */ page) {
  if (page !== "drives" && page !== "settings") return;
  state.page = page;
  if (location.hash !== `#${page}`) history.replaceState(null, "", `#${page}`);
  render();
  /** @type {HTMLElement} */ (document.getElementById("content")).scrollTop = 0;
  if (page === "settings") refreshAutostart();
}

async function refreshAutostart() {
  try { state.autostart = await invoke("autostart_enabled"); } catch { state.autostart = null; }
  render();
}

function onSnapshot(/** @type {any} */ snap) {
  const before = state.snapshot.service.state;
  state.snapshot = snap;
  if (before !== snap.service.state) {
    if (snap.service.state === "connected") announce("Connected to the Orchard service");
    else if (snap.service.state === "disconnected") announce("The Orchard service isn't running");
  }
  render();
}

async function main() {
  initUnlockDialog();
  initConfirmDialog();
  for (const a of document.querySelectorAll(".nav-item")) {
    a.addEventListener("click", (e) => {
      e.preventDefault();
      go(/** @type {HTMLElement} */ (a).dataset.page || "drives");
    });
  }
  // Fluent keyboard: arrows move between nav items.
  document.querySelector(".nav-list")?.addEventListener("keydown", (e) => {
    const ke = /** @type {KeyboardEvent} */ (e);
    if (ke.key !== "ArrowDown" && ke.key !== "ArrowUp") return;
    const items = /** @type {HTMLElement[]} */ ([...document.querySelectorAll(".nav-item")]);
    const i = items.indexOf(/** @type {HTMLElement} */ (document.activeElement));
    if (i < 0) return;
    ke.preventDefault();
    items[(i + (ke.key === "ArrowDown" ? 1 : items.length - 1)) % items.length].focus();
  });
  window.addEventListener("hashchange", () => go(location.hash.slice(1)));

  await listen("orchard://snapshot", (/** @type {any} */ e) => onSnapshot(e.payload));
  await listen("orchard://notice", (/** @type {any} */ e) => addNotice("error", e.payload.message));
  await listen("orchard://navigate", (/** @type {any} */ e) => go(e.payload));

  invoke("app_info").then((/** @type {any} */ info) => { state.version = info.version; render(); });
  onSnapshot(await invoke("snapshot"));
  if (state.page === "settings") refreshAutostart();
}

main();
