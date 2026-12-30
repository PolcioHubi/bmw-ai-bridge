/* ==========================================================================
   BMW AI Bridge Cockpit — pre-paint cockpit language resolver (#7)

   Loaded synchronously from <head> so `<html lang>` is correct on the very first paint. index.html
   previously hardcoded `lang="pl"` and only applyUiLang() corrected it once boot() had run, so the
   document was parsed and announced to assistive tech as Polish regardless of the operator's choice
   (WCAG 3.1.2, Language of Parts).

   This must be an external file, not an inline <script>: the UI server sends
   `Content-Security-Policy: default-src 'self'` (ui_server.py), which blocks inline execution. An
   inline resolver fails silently — the console logs a CSP violation, `<html lang>` stays wrong, and
   `?lang=` and browser-language detection stop working with no other symptom.

   Resolution order implemented here: ?lang= > localStorage > navigator languages.
   The install-wide `[ui] language` from bridge.toml cannot be known synchronously, so app.js applies
   it from /api/state only when this script resolved nothing (window.__BMW_BOOT_LANG__ === "").
   ========================================================================== */
(function () {
  "use strict";

  var SUPPORTED = ["pl", "en"];

  function normalize(raw) {
    var code = String(raw || "").trim().toLowerCase().split(/[-_]/)[0];
    return SUPPORTED.indexOf(code) >= 0 ? code : "";
  }

  var lang = "";

  // 1. Explicit ?lang= override, so the cockpit can be opened in a given language from a bookmark,
  //    a script, or the UI server's own webbrowser.open() call.
  try {
    lang = normalize(new URLSearchParams(window.location.search).get("lang"));
  } catch (_) {}

  // 2. The operator's own saved choice.
  if (!lang) {
    try {
      lang = normalize(localStorage.getItem("bmw_bridge_lang"));
    } catch (_) {}
  }

  // 3. Browser language. A first-time visitor on an en-US browser used to be served Polish.
  if (!lang) {
    try {
      var navs = (navigator.languages && navigator.languages.length)
        ? navigator.languages
        : [navigator.language || ""];
      for (var i = 0; i < navs.length; i += 1) {
        var cand = normalize(navs[i]);
        if (cand) {
          lang = cand;
          break;
        }
      }
    } catch (_) {}
  }

  // "" signals "nothing more specific than the config default applies", which app.js needs in order
  // to decide whether /api/state's ui_language may override the startup language.
  window.__BMW_BOOT_LANG__ = lang;
  document.documentElement.lang = lang || "pl";
})();
