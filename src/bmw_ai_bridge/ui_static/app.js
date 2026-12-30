/* ==========================================================================
   BMW AI Bridge Cockpit — Legacy app.js Manifest Shim (Zero-Write UI)
   index.html loads the modular CSP-safe <script defer> bundle under js/*.js.
   ========================================================================== */
(() => {
  "use strict";
  window.BmwCockpitManifest = Object.freeze([
    "js/i18n.js",
    "js/state.js",
    "js/charts.js",
    "js/panels-safety.js",
    "js/panels-overview.js",
    "js/panels-ista.js",
    "js/panels-esys.js",
    "js/telemetry.js",
    "js/boot.js",
  ]);
})();
