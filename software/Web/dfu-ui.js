/* dfu-ui.js — wires the Firmware-flash panel to dfu.js.
 * Uses canary.js globals (request, connected, wantConn) and fullcmd.js's CU map.
 * One Flash button: enter the bootloader, then grab the DFU device inside the
 * same click (BLE chooser for the CU-/CL- advertiser, or an already-granted USB
 * port), then load firmware and flash. The chooser is the browser's permission
 * ask; it must fire within the click's user-activation window, so firmware is
 * loaded AFTER the device is connected, not before.
 */
(function () {
  'use strict';
  var model = 0;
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

  async function loadFirmware() {
    if (src.value === 'upload') {
      if (!file.files || !file.files[0]) throw new Error('choose a .zip first');
      log('Reading ' + file.files[0].name + '…');
      return await file.files[0].arrayBuffer();
    }
    try { model = (await request(CU.GET_DEVICE_MODEL)).data[0]; } catch (e) { model = 0; }
    log('Fetching latest nightly (' + (model === 1 ? 'lite' : 'ultra') + ') via proxy…');
    return await DFU.fetchNightly(model, fwProxyBase());
  }

  $id('f_flash').addEventListener('click', async function () {
    var btn = this; btn.disabled = true;
    var t = null;
    try {
      result('', ''); $id('f_log').textContent = ''; $id('f_prog').value = 0;
      if (typeof connected === 'function' && !connected()) throw new Error('connect to the device first');
      if (src.value === 'upload' && (!file.files || !file.files[0])) throw new Error('choose a .zip first');
      var tp = $id('f_tp').value;

      // Enter the bootloader and immediately claim the DFU device, so the BLE
      // chooser / USB port request happen while the click is still "active".
      try { wantConn = false; } catch (e) {}
      log('Entering bootloader…');
      await Promise.race([request(CU.ENTER_BOOTLOADER).catch(function () {}), sleep(1500)]);

      if (tp === 'serial') t = await DFU.serialReuse(log) || await DFU.serialConnect(log);
      else                 t = await DFU.bleConnect(log);   // chooser for CU-… / CL-…

      log('Loading firmware…');
      var img = await DFU.parseDfuZip(await loadFirmware());
      result('Flashing — do not disconnect…', '');
      await DFU.runDfu(t, img.init, img.fw, function (p) { $id('f_prog').value = p; }, log);
      result('Done — device rebooting into the new firmware. Reconnect when it is back.', 'ok');
      log('Done.');
    } catch (e) {
      result('Flash failed: ' + e.message, 'err'); log('ERROR ' + e.message);
    } finally {
      if (t) { try { await t.close(); } catch (e) {} }
      btn.disabled = false;
    }
  });
})();
