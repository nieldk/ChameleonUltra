/* dfu-ui.js — wires the Firmware-flash panel to dfu.js.
 * Uses canary.js globals (request, connected) and fullcmd.js's CU map.
 * Two-click flow so Web Bluetooth/Serial device selection keeps its user gesture.
 */
(function () {
  'use strict';
  var fwBytes = null, model = 0;
  function $id(id) { return document.getElementById(id); }
  function log(msg) { var el = $id('f_log'); if (el) { el.textContent += msg + '\n'; el.scrollTop = el.scrollHeight; } }
  function result(msg, cls) { var el = $id('f_result'); if (el) { el.textContent = msg; el.className = 'result' + (cls ? ' ' + cls : ''); } }

  var src = $id('f_src'), file = $id('f_file');
  if (!src) return;                                  // panel not present
  src.addEventListener('change', function () { file.hidden = src.value !== 'upload'; });

  // Firmware proxy base: the rsess Worker's origin (derived from the relay URL
  // field, ws->http), else the CSP-allowed default. GitHub can't be fetched
  // directly from the browser, so the nightly goes through the Worker's ?fw=.
  function fwProxyBase() {
    var el = $id('relayUrl');
    var v = (el && el.value || '').trim();
    if (v) { try { return new URL(v.replace(/^ws/, 'http')).origin; } catch (e) {} }
    return 'https://phreakbyte-rsess-relay.phreakbyte.workers.dev';
  }

  // Step 1 — load the image (+ model) and reboot into the bootloader.
  $id('f_prep').addEventListener('click', async function () {
    try {
      result('', ''); $id('f_log').textContent = ''; $id('f_prog').value = 0;
      $id('f_flash').disabled = true; fwBytes = null;
      if (typeof connected === 'function' && !connected()) throw new Error('connect to the device first');

      if (src.value === 'upload') {
        if (!file.files || !file.files[0]) throw new Error('choose a .zip first');
        log('Reading ' + file.files[0].name + '…');
        fwBytes = await file.files[0].arrayBuffer();
      } else {
        try { model = (await request(CU.GET_DEVICE_MODEL)).data[0]; } catch (e) { model = 0; }
        log('Fetching latest nightly (' + (model === 1 ? 'lite' : 'ultra') + ') via proxy…');
        fwBytes = await DFU.fetchNightly(model, fwProxyBase());
      }
      await DFU.parseDfuZip(fwBytes);                // validate before rebooting
      log('Firmware ready (' + fwBytes.byteLength + ' bytes). Entering bootloader…');
      try { await request(CU.ENTER_BOOTLOADER); } catch (e) { /* device drops the link entering DFU */ }
      result('Device is entering the bootloader. Wait ~3 s for it to re-advertise, then click step 2.', 'ok');
      $id('f_flash').disabled = false;
    } catch (e) { result('Prepare failed: ' + e.message, 'err'); log('ERROR ' + e.message); }
  });

  // Step 2 — reconnect to the DFU device (user gesture) and flash.
  $id('f_flash').addEventListener('click', async function () {
    if (!fwBytes) { result('Run step 1 first.', 'err'); return; }
    var btn = this; btn.disabled = true;
    var t = null;
    try {
      var img = await DFU.parseDfuZip(fwBytes);
      var tp = $id('f_tp').value;
      t = (tp === 'serial') ? await DFU.serialConnect(log) : await DFU.bleConnect(log);
      result('Flashing — do not disconnect…', '');
      await DFU.runDfu(t, img.init, img.fw, function (p) { $id('f_prog').value = p; }, log);
      result('Done — device rebooting into the new firmware.', 'ok');
      log('Done.');
    } catch (e) {
      result('Flash failed: ' + e.message, 'err'); log('ERROR ' + e.message);
    } finally {
      if (t) { try { await t.close(); } catch (e) {} }
      btn.disabled = false;
    }
  });
})();
