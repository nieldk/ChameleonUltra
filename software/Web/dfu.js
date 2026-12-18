/* dfu.js — nRF5 Secure DFU flasher for the Phreakbyte web console.
 *
 * Two transports:
 *   - Web Bluetooth: Secure DFU service 0xFE59, control point 8EC90001.., packet 8EC90002..
 *   - Web Serial:    SLIP-framed Secure DFU over the bootloader CDC port (OBJECT_WRITE 0x08)
 * Firmware source: an uploaded Nordic DFU .zip, or the latest nightly from GitHub.
 *
 * Relies on canary.js globals: request(), CU map (via fullcmd.js), $(), showErr().
 * The device must be put into the bootloader (ENTER_BOOTLOADER) first; because
 * Web Bluetooth/Serial device selection needs a user gesture, flashing is a
 * two-click flow: "Enter bootloader", then "Select device & flash".
 */
(function (global) {
  'use strict';

  // ---- Secure DFU constants ----------------------------------------------
  var DFU_SVC = 0xFE59;
  var CP_UUID = '8ec90001-f315-4f60-9fb8-838830daea50';
  var PK_UUID = '8ec90002-f315-4f60-9fb8-838830daea50';
  var OP = { CREATE: 0x01, SET_PRN: 0x02, CALC_CRC: 0x03, EXECUTE: 0x04,
             SELECT: 0x06, MTU_GET: 0x07, OBJECT_WRITE: 0x08, RESPONSE: 0x60 };
  var RES_OK = 0x01;
  var OBJ_CMD = 0x01, OBJ_DATA = 0x02;
  var RESEND_DELAY = 300, MAX_ATTEMPTS = 3;

  function sleep(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }
  function u32le(v) { return [v & 0xFF, (v >>> 8) & 0xFF, (v >>> 16) & 0xFF, (v >>> 24) & 0xFF]; }
  function rd32(b, o) { return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0; }
  function rd16(b, o) { return (b[o] | (b[o + 1] << 8)) >>> 0; }

  // ---- CRC32 (IEEE, reflected — matches nRF crc32_compute) ----------------
  var CRC_T = (function () {
    var t = new Uint32Array(256);
    for (var n = 0; n < 256; n++) { var c = n; for (var k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1); t[n] = c >>> 0; }
    return t;
  })();
  function crc32(bytes, seed) {
    var c = (seed === undefined) ? 0xFFFFFFFF : (~seed) >>> 0;
    for (var i = 0; i < bytes.length; i++) c = CRC_T[(c ^ bytes[i]) & 0xFF] ^ (c >>> 8);
    return (~c) >>> 0;
  }

  // ---- minimal unzip (stored + deflate via DecompressionStream) -----------
  async function inflateRaw(bytes) {
    var ds = new DecompressionStream('deflate-raw');
    var stream = new Blob([bytes]).stream().pipeThrough(ds);
    return new Uint8Array(await new Response(stream).arrayBuffer());
  }
  async function unzip(ab) {
    var dv = new DataView(ab), u8 = new Uint8Array(ab), files = {}, i = 0, dec = new TextDecoder();
    while (i + 30 <= u8.length && dv.getUint32(i, true) === 0x04034b50) {
      var flags = dv.getUint16(i + 6, true);
      var method = dv.getUint16(i + 8, true);
      var compSize = dv.getUint32(i + 18, true);
      var nameLen = dv.getUint16(i + 26, true);
      var extraLen = dv.getUint16(i + 28, true);
      if (flags & 0x08) throw new Error('zip uses streamed sizes (data descriptor) — not supported');
      var name = dec.decode(u8.subarray(i + 30, i + 30 + nameLen));
      var start = i + 30 + nameLen + extraLen;
      var comp = u8.subarray(start, start + compSize);
      files[name] = (method === 0) ? comp.slice() : (method === 8) ? await inflateRaw(comp)
                    : (function () { throw new Error('unsupported zip method ' + method); })();
      i = start + compSize;
    }
    return files;
  }
  async function parseDfuZip(ab) {
    var files = await unzip(ab);
    if (!files['manifest.json']) throw new Error('no manifest.json in DFU zip');
    var m = JSON.parse(new TextDecoder().decode(files['manifest.json'])).manifest;
    var img = m.application || m.softdevice_bootloader || m.bootloader || m.softdevice;
    if (!img) throw new Error('no image in manifest');
    var init = files[img.dat_file], fw = files[img.bin_file];
    if (!init || !fw) throw new Error('manifest names missing files');
    return { init: init, fw: fw };
  }

  // ---- response helpers ---------------------------------------------------
  function okResp(r, op) { return r && r.length >= 3 && r[0] === OP.RESPONSE && r[1] === op && r[2] === RES_OK; }

  // ---- Web Bluetooth transport -------------------------------------------
  async function bleTransport(dev, svc, log) {
    var cp = await svc.getCharacteristic(CP_UUID);
    var pk = await svc.getCharacteristic(PK_UUID);
    var waiter = null;
    cp.addEventListener('characteristicvaluechanged', function (e) {
      var v = new Uint8Array(e.target.value.buffer);
      if (waiter) { var w = waiter; waiter = null; w(v); }
    });
    await cp.startNotifications();
    function nextNotify(timeout) {
      return new Promise(function (res, rej) {
        var t = setTimeout(function () { waiter = null; rej(new Error('DFU control timeout')); }, timeout);
        waiter = function (v) { clearTimeout(t); res(v); };
      });
    }
    return {
      kind: 'ble',
      pkt: 244,                                  // optimistic; drops to 20 on failure
      async cp(cmd, timeout) {
        var p = nextNotify(timeout || 5000);
        await cp.writeValueWithResponse(new Uint8Array(cmd));
        return p;
      },
      async writeData(bytes) {
        for (var o = 0; o < bytes.length; o += this.pkt) {
          try { await pk.writeValueWithoutResponse(bytes.slice(o, o + this.pkt)); }
          catch (err) { if (this.pkt === 20) throw err; this.pkt = 20; throw err; }  // retry object at 20B
        }
      },
      async setupMtu() { /* BLE: MTU is implicit; pkt starts at 244 */ },
      async close() { try { await cp.stopNotifications(); } catch (e) {} try { dev.gatt.disconnect(); } catch (e) {} }
    };
  }
  // Fresh pick (two-click fallback): user selects the CU/CL DFU advertiser.
  async function bleConnect(log) {
    if (!navigator.bluetooth) throw new Error('Web Bluetooth not available (use Chrome/Edge, or Bluefy on iOS)');
    log('Select the device advertising in DFU mode (CU / CL)…');
    var dev = await navigator.bluetooth.requestDevice({
      filters: [{ namePrefix: 'CU' }, { namePrefix: 'CL' }, { services: [DFU_SVC] }],
      optionalServices: [DFU_SVC]
    });
    var svc = await (await dev.gatt.connect()).getPrimaryService(DFU_SVC);
    return bleTransport(dev, svc, log);
  }
  // One-click: reuse the already-granted device object (the app connection), which
  // works without a new picker IF the bootloader keeps the same BLE address and
  // DFU_SVC was in that device's optionalServices. Returns null if it never shows.
  async function bleReuse(dev, log) {
    if (!dev || !dev.gatt) return null;
    log('Reconnecting to the device in DFU mode…');
    var svc = null;
    for (var i = 0; i < 30 && !svc; i++) {
      try {
        if (!dev.gatt.connected) await dev.gatt.connect();
        svc = await dev.gatt.getPrimaryService(DFU_SVC);
      } catch (e) { svc = null; await sleep(1000); }
    }
    if (!svc) return null;
    return bleTransport(dev, svc, log);
  }

  // ---- Web Serial transport (SLIP) ---------------------------------------
  var SLIP_END = 0xC0, SLIP_ESC = 0xDB, SLIP_ESC_END = 0xDC, SLIP_ESC_ESC = 0xDD;
  function slipEncode(data) {
    var out = [];
    for (var i = 0; i < data.length; i++) {
      var b = data[i];
      if (b === SLIP_END) { out.push(SLIP_ESC, SLIP_ESC_END); }
      else if (b === SLIP_ESC) { out.push(SLIP_ESC, SLIP_ESC_ESC); }
      else out.push(b);
    }
    out.push(SLIP_END);
    return new Uint8Array(out);
  }
  async function serialConnect(log) {
    if (!('serial' in navigator)) throw new Error('Web Serial not available (use desktop Chrome/Edge)');
    log('Select the bootloader serial port…');
    var port = await navigator.serial.requestPort();
    return serialTransportFromPort(port, log);
  }
  // One-click: reuse an already-granted port (opens without a picker). Returns
  // null if none opens — e.g. the bootloader re-enumerated as a new device.
  async function serialReuse(log) {
    if (!('serial' in navigator)) return null;
    var ports = await navigator.serial.getPorts();
    for (var i = ports.length - 1; i >= 0; i--) {
      try { return await serialTransportFromPort(ports[i], log); } catch (e) {}
    }
    return null;
  }
  async function serialTransportFromPort(port, log) {
    await port.open({ baudRate: 115200 });
    var writer = port.writable.getWriter();
    var reader = port.readable.getReader();

    // SLIP frame reader -> queue of decoded frames; cp() awaits the next one.
    var frames = [], frameWaiters = [], buf = [], esc = false, alive = true;
    (async function readLoop() {
      try {
        while (alive) {
          var r = await reader.read();
          if (r.done) break;
          var d = r.value;
          for (var i = 0; i < d.length; i++) {
            var b = d[i];
            if (b === SLIP_END) {
              if (buf.length) { var f = new Uint8Array(buf); buf = []; if (frameWaiters.length) frameWaiters.shift()(f); else frames.push(f); }
            } else if (esc) { buf.push(b === SLIP_ESC_END ? SLIP_END : b === SLIP_ESC_ESC ? SLIP_ESC : b); esc = false; }
            else if (b === SLIP_ESC) esc = true;
            else buf.push(b);
          }
        }
      } catch (e) {}
    })();
    function nextFrame(timeout) {
      if (frames.length) return Promise.resolve(frames.shift());
      return new Promise(function (res, rej) {
        var t = setTimeout(function () {
          var k = frameWaiters.indexOf(resolve); if (k >= 0) frameWaiters.splice(k, 1);
          rej(new Error('DFU serial timeout'));
        }, timeout);
        function resolve(f) { clearTimeout(t); res(f); }
        frameWaiters.push(resolve);
      });
    }
    var t = {
      kind: 'serial',
      pkt: 64,
      async cp(cmd, timeout) {
        await writer.write(slipEncode(cmd));
        return nextFrame(timeout || 5000);
      },
      async writeData(bytes) {
        for (var o = 0; o < bytes.length; o += this.pkt) {
          var frame = new Uint8Array(1 + Math.min(this.pkt, bytes.length - o));
          frame[0] = OP.OBJECT_WRITE; frame.set(bytes.subarray(o, o + frame.length - 1), 1);
          await writer.write(slipEncode(frame));         // OBJECT_WRITE has no response
        }
      },
      async setupMtu() {
        try {
          var r = await this.cp([OP.MTU_GET], 3000);
          if (okResp(r, OP.MTU_GET) && r.length >= 5) {
            var mtu = rd16(r, 3);
            if (mtu >= 5) this.pkt = Math.max(1, ((mtu - 1) >> 1) - 1);   // (mtu-1)/2-1, SLIP worst case
          }
        } catch (e) { /* keep default */ }
      },
      async close() { alive = false; try { reader.cancel(); } catch (e) {} try { reader.releaseLock(); } catch (e) {} try { writer.releaseLock(); } catch (e) {} try { await port.close(); } catch (e) {} }
    };
    return t;
  }

  // ---- Secure DFU object procedure (transport-agnostic) ------------------
  async function setPrn(t) { var r = await t.cp([OP.SET_PRN, 0, 0]); if (!okResp(r, OP.SET_PRN)) throw new Error('SET_PRN failed'); }

  async function transferObject(t, data, type, onProgress, log) {
    var sel = await t.cp([OP.SELECT, type]);
    if (!okResp(sel, OP.SELECT)) throw new Error('SELECT failed');
    var maxSize = rd32(sel, 3) || 4096;
    var sent = 0, running = 0, first = true;
    while (sent < data.length) {
      var chunk = Math.min(data.length - sent, maxSize);
      var slice = data.subarray(sent, sent + chunk);
      var ok = false;
      for (var attempt = 0; attempt < MAX_ATTEMPTS && !ok; attempt++) {
        if (attempt > 0) { await sleep(RESEND_DELAY); if (attempt >= 2 && t.pkt > 20) { t.pkt = 20; log('resend — 20-byte packets'); } }
        var cr = await t.cp([OP.CREATE, type].concat(u32le(chunk)));
        if (!okResp(cr, OP.CREATE)) continue;
        try { await t.writeData(slice); } catch (e) { log('packet write failed: ' + e.message); continue; }
        var cc = await t.cp([OP.CALC_CRC]);
        if (!okResp(cc, OP.CALC_CRC)) continue;
        var devOff = rd32(cc, 3), devCrc = rd32(cc, 7);
        var want = first ? crc32(slice) : crc32(slice, running);
        if (devCrc !== want || devOff !== sent + chunk) { log('CRC mismatch, retry ' + (attempt + 1) + '/' + MAX_ATTEMPTS); continue; }
        var isFinal = (type === OBJ_DATA) && (sent + chunk >= data.length);
        try {
          var ex = await t.cp([OP.EXECUTE], isFinal ? 3000 : 5000);
          if (!okResp(ex, OP.EXECUTE)) continue;
        } catch (e) { if (!isFinal) continue; /* device reset before replying */ }
        running = want; first = false; sent += chunk; ok = true;
        if (type === OBJ_DATA && onProgress) onProgress(Math.floor(100 * sent / data.length));
      }
      if (!ok) throw new Error('object transfer failed after ' + MAX_ATTEMPTS + ' tries');
    }
  }

  async function runDfu(t, init, fw, onProgress, log) {
    await t.setupMtu();
    log('packet size ' + t.pkt + ' bytes');
    await setPrn(t);
    log('Sending init packet…');
    await transferObject(t, init, OBJ_CMD, null, log);
    log('Sending firmware…');
    await transferObject(t, fw, OBJ_DATA, onProgress, log);
    if (onProgress) onProgress(100);
  }

  // ---- firmware sources ---------------------------------------------------
  // GitHub does not send CORS on release-asset bytes, so the browser cannot fetch
  // them directly; go through a same-host proxy (the rsess Worker's ?fw= route),
  // which is already allowed by the page CSP's connect-src.
  async function fetchNightly(model, proxyBase) {
    var prefix = (model === 1) ? 'lite' : 'ultra';
    if (!proxyBase) throw new Error('no firmware proxy configured (GitHub blocks direct browser download)');
    var sep = proxyBase.indexOf('?') >= 0 ? '&' : '?';
    var r = await fetch(proxyBase + sep + 'fw=' + prefix);
    if (!r.ok) {
      var t = await r.text().catch(function () { return ''; });
      throw new Error('nightly proxy returned ' + r.status + (t ? ': ' + t.slice(0, 160) : ''));
    }
    return await r.arrayBuffer();
  }

  global.DFU = {
    parseDfuZip: parseDfuZip,
    fetchNightly: fetchNightly,
    bleConnect: bleConnect,
    bleReuse: bleReuse,
    serialConnect: serialConnect,
    serialReuse: serialReuse,
    runDfu: runDfu
  };
})(window);
