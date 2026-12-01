// Runs before first paint: turn on the Mica-transparent background only when
// the window really has Mica (set by the app's initialization script).
if (window.__ORCHARD__ && window.__ORCHARD__.mica) {
  document.documentElement.classList.add("mica");
}
