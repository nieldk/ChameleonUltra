/* dfu-ui.js — wires the Firmware-flash panel to dfu.js.
 * Uses canary.js globals (request, connected, device, usbPort, wantConn) and
 * fullcmd.js's CU map. One-click where possible: after ENTER_BOOTLOADER it
 * reuses the already-granted BLE device (or an already-granted serial port) so
 * no device picker is needed. Falls back to a manual picker (step 2) only if
 * the device re-advertises somewhere this page can't reach without a gesture.
 */
(function () {
  'use strict';
  var fwBytes = null, model = 0, bleDev = null;
  function $id(id) { return document.getElementById(id); }
  function log(msg) { var el = $id('f_log'); if (el) { el.textContent += msg + '\n'; el.scrollTop = el.scrollHeight; } }
  function result(msg, cls) { var el = $id('f_result'); if (el) { el.textContent = msg; el.className = 'result' + (cls ? ' ' + cls : ''); } }
  function sleep(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }

  var src = $id('f_src'), file = $id('f_file');
  if (!src) return;                                  // panel not present
  src.addEventListener('change', function () { file.hidden = src.value !== 'upload'; });

  // Firmware proxy base: the rsess Worker's origin (from the relay URL field,
  // ws->http), else the CSP-allowed default. GitHub can't be fetched directly.
  function fwProxyBase() {
    var el = $id('relayUrl');
    var v = (el && el.value || '').trim();
    if (v) { try { return new URL(v.replace(/^ws/, 'http')).origin; } catch (e) {} }
    return 'https://phreakbyte-rsess-relay.phreakbyte.workers.dev';
  }

  async function flashWith(t) {
    var img = await DFU.parseDfuZip(fwBytes);
    result('Flashing — do not disconnect…', '');
    try {
      await DFU.runDfu(t, img.init, img.fw, function (p) { $id('f_prog').value = p; }, log);
      result('Done — device rebooting into the new firmware. Reconnect when it is back.', 'ok');
      log('Done.');
    } finally { try { await t.close(); } catch (e) {} }
  }

  // Step 1 — load the image, reboot into the bootloader, and (one-click) reuse
  // the current connection to flash. Only enables step 2 if that reuse fails.
  $id('f_prep').addEventListener('click', async function () {
    try {
      result('', ''); $id('f_log').textContent = ''; $id('f_prog').value = 0;
      $id('f_flash').disabled = true; fwBytes = null;
      if (typeof connected === 'function' && !connected()) throw new Error('connect to the device first');
      var tp = $id('f_tp').value;
      bleDev = (tp === 'ble' && typeof device !== 'undefined') ? device : null;

      if (src.value === 'upload') {
        if (!file.files || !file.files[0]) throw new Error('choose a .zip first');
        log('Reading ' + file.files[0].name + '…');
        fwBytes = await file.files[0].arrayBuffer();
      } else {
        try { model = (await request(CU.GET_DEVICE_MODEL)).data[0]; } catch (e) { model = 0; }
        log('Fetching latest nightly (' + (model === 1 ? 'lite' : 'ultra') + ') via proxy…');
        fwBytes = await DFU.fetchNightly(model, fwProxyBase());
      }
      await DFU.parseDfuZip(fwBytes);                          // validate before rebooting
      log('Firmware ready (' + fwBytes.byteLength + ' bytes). Entering bootloader…');
      try { wantConn = false; } catch (e) {}                   // stop canary fighting for the link
      try { await request(CU.ENTER_BOOTLOADER); } catch (e) {} // device drops the link entering DFU
      await sleep(2500);                                       // let it reboot and re-advertise

      var t = (tp === 'serial') ? await DFU.serialReuse(log) : await DFU.bleReuse(bleDev, log);
      if (t) { await flashWith(t); return; }                   // one-click path done

      log('Could not auto-reconnect — pick the device with step 2.');
      result('Device is in the bootloader. Click step 2 to select it and flash.', 'ok');
      $id('f_flash').disabled = false;
    } catch (e) { result('Failed: ' + e.message, 'err'); log('ERROR ' + e.message); }
  });

  // Step 2 — manual picker fallback (fresh user gesture).
  $id('f_flash').addEventListener('click', async function () {
    if (!fwBytes) { result('Run step 1 first.', 'err'); return; }
    var btn = this; btn.disabled = true;
    try {
      var tp = $id('f_tp').value;
      var t = (tp === 'serial') ? await DFU.serialConnect(log) : await DFU.bleConnect(log);
      await flashWith(t);
    } catch (e) { result('Flash failed: ' + e.message, 'err'); log('ERROR ' + e.message); }
    finally { btn.disabled = false; }
  });
})();
