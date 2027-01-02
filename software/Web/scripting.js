"use strict";
/* Command-script runner (Scripts tab).
 *
 * The CLI's `script run` executes Python/Lua that calls cu.console(); this page
 * ships a documented hardened CSP (script-src 'self', see remote-session.md),
 * so an eval/new Function engine is deliberately avoided. A script here is a
 * list of CLI commands -- one per line -- run through the same terminal
 * dispatch the Terminal tab uses (window.Phreak.console). Directives:
 *   # ...   // ...   -- ...     comment (line ignored)
 *   sleep <seconds>             wait, e.g. `sleep 0.5`
 * Any other non-blank line is run as a CLI command and its output captured.
 * Full-logic scripting (loops/branches) would need the JS engine option, which
 * requires 'unsafe-eval' in the CSP; not enabled here.
 */
(function () {
  const STORE = "cuScripts";
  let running = false, cancel = false;

  function library() {
    try { return JSON.parse(localStorage.getItem(STORE) || "{}"); }
    catch (_) { return {}; }
  }
  function saveLibrary(lib) {
    try { localStorage.setItem(STORE, JSON.stringify(lib)); } catch (_) {}
  }

  const SLEEP = /^sleep\s+([0-9]+(?:\.[0-9]+)?)\s*$/i;
  const COMMENT = /^\s*(#|\/\/|--)/;

  // Run `text` line by line. onLine(text, cls) receives each output row.
  // Returns when the script finishes or is stopped.
  async function run(text, onLine) {
    if (running) throw new Error("a script is already running");
    if (!window.Phreak || typeof window.Phreak.console !== "function")
      throw new Error("terminal not ready");
    running = true; cancel = false;
    const emit = onLine || (() => {});
    try {
      const lines = String(text).split(/\r?\n/);
      for (let n = 0; n < lines.length; n++) {
        if (cancel) { emit("-- stopped --", "meta"); break; }
        const line = lines[n];
        if (!line.trim() || COMMENT.test(line)) continue;
        const m = line.match(SLEEP);
        if (m) {
          emit("chameleon> " + line.trim(), "echo");
          await sleep(parseFloat(m[1]) * 1000);
          continue;
        }
        emit("chameleon> " + line.trim(), "echo");
        let out;
        try {
          out = await window.Phreak.console(line.trim());
        } catch (e) {
          emit("error: " + (e && e.message ? e.message : e), "err");
          emit("-- aborted on error (line " + (n + 1) + ") --", "meta");
          break;
        }
        if (out) emit(out);
      }
    } finally {
      running = false;
    }
  }

  function stop() { cancel = true; }
  function isRunning() { return running; }
  function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

  window.CUScript = { run, stop, isRunning, library, saveLibrary };

  /* ---- Scripts tab wiring (no-op if the tab isn't present) ---- */
  function $(id) { return document.getElementById(id); }

  function initUI() {
    const editor = $("script_src");
    if (!editor) return;
    const out = $("script_out");
    const sel = $("script_lib");
    const name = $("script_name");
    const runBtn = $("script_run");
    const stopBtn = $("script_stop");
    const saveBtn = $("script_save");
    const delBtn = $("script_del");
    const clearBtn = $("script_clear");
    const file = $("script_file");

    function print(text, cls) {
      if (!out) return;
      for (const l of String(text).split("\n")) {
        const row = document.createElement("div");
        if (cls) row.className = "script-" + cls;
        row.textContent = l;
        out.appendChild(row);
      }
      out.scrollTop = out.scrollHeight;
    }

    function refreshLib() {
      if (!sel) return;
      const lib = library();
      const names = Object.keys(lib).sort();
      sel.innerHTML = "<option value=\"\">-- saved scripts --</option>" +
        names.map((k) => "<option>" + k.replace(/[&<>]/g, "") + "</option>").join("");
    }

    if (runBtn) runBtn.addEventListener("click", async () => {
      if (CUScript.isRunning()) return;
      if (out) out.textContent = "";
      runBtn.disabled = true;
      try { await run(editor.value, print); }
      catch (e) { print("error: " + (e && e.message ? e.message : e), "err"); }
      finally { runBtn.disabled = false; }
    });
    if (stopBtn) stopBtn.addEventListener("click", () => stop());
    if (clearBtn) clearBtn.addEventListener("click", () => { if (out) out.textContent = ""; });

    if (saveBtn) saveBtn.addEventListener("click", () => {
      const k = (name && name.value || "").trim();
      if (!k) { print("give the script a name first", "err"); return; }
      const lib = library(); lib[k] = editor.value; saveLibrary(lib); refreshLib();
      if (sel) sel.value = k;
      print("-- saved '" + k + "' --", "meta");
    });
    if (delBtn) delBtn.addEventListener("click", () => {
      const k = sel && sel.value; if (!k) return;
      const lib = library(); delete lib[k]; saveLibrary(lib); refreshLib();
      print("-- deleted '" + k + "' --", "meta");
    });
    if (sel) sel.addEventListener("change", () => {
      const k = sel.value; if (!k) return;
      const lib = library();
      if (k in lib) { editor.value = lib[k]; if (name) name.value = k; }
    });
    if (file) file.addEventListener("change", () => {
      const f = file.files && file.files[0]; if (!f) return;
      const r = new FileReader();
      r.onload = () => { editor.value = r.result; if (name && !name.value) name.value = f.name; };
      r.readAsText(f);
      file.value = "";
    });

    refreshLib();
  }

  if (document.readyState === "loading")
    document.addEventListener("DOMContentLoaded", initUI);
  else
    initUI();
})();
