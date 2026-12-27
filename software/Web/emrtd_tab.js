"use strict";
/* Passport tab: rendering for emrtd.js. Card data only goes in via textContent. */
(() => {
  const root = $("pp_result");
  let urls = [], jp2 = null;

  const el = (tag, cls, text) => {
    const e = document.createElement(tag);
    if(cls) e.className = cls;
    if(text!==undefined) e.textContent = text;
    return e;
  };
  const clean = v => String(v).replace(/[\x00-\x1F\x7F-\x9F]/g, "?");
  function blobUrl(bytes, type){
    const u = URL.createObjectURL(new Blob([bytes], {type}));
    urls.push(u);
    return u;
  }

  // iOS web views (Bluefy) ignore blob downloads
  const ios = /iP(ad|hone|od)/.test(navigator.userAgent) ||
    (navigator.platform==="MacIntel" && navigator.maxTouchPoints>1);

  function clear(){
    urls.forEach(u=>URL.revokeObjectURL(u));
    urls = [];
    root.textContent = "";
    showResult($("pp_status"), "");
  }

  // browsers don't show JPEG 2000; OpenJPEG from pdf.js, loaded on first use
  function loadJp2(){
    if(!jp2) jp2 = (async () => {
      const base = new URL("openjpeg/", document.baseURI);
      const {default: OpenJPEG} = await import(new URL("openjpeg.js", base).href);
      const res = await fetch(new URL("openjpeg.wasm", base));
      if(!res.ok) throw new Error("openjpeg.wasm: HTTP "+res.status);
      const wasm = await res.arrayBuffer();
      return new Promise((ok, fail) => OpenJPEG({
        warn: console.warn,
        instantiateWasm: (imports, done) => {
          WebAssembly.instantiate(wasm, imports).then(r=>done(r.instance), fail);
          return {};
        }
      }).then(ok, fail));
    })().catch(e => { jp2 = null; throw e; });
    return jp2;
  }

  async function decodeJp2(image, width, height){
    const m = await loadJp2();
    const p = m._malloc(image.length);
    try{
      m.writeArrayToMemory(image, p);
      if(m._jp2_decode(p, image.length, 0, false, false, 0, false))
        throw new Error(m.errorMessages || "decode failed");
      const rgba = m.imageData;
      m.imageData = null;
      delete m.errorMessages;
      if(rgba.length !== width*height*4) throw new Error("unexpected image layout");
      const canvas = el("canvas", "pp-img");
      canvas.width = width; canvas.height = height;
      canvas.getContext("2d").putImageData(new ImageData(new Uint8ClampedArray(rgba), width, height), 0, 0);
      return canvas;
    }finally{ m._free(p); }
  }

  // width/height from the SIZ marker, present in both JP2 and raw codestream
  function sizSize(b){
    for(let i=0;i+24<=b.length;i++){
      if(b[i]!==0xFF || b[i+1]!==0x51) continue;
      const v = new DataView(b.buffer, b.byteOffset+i+6, 16);
      return [v.getUint32(0)-v.getUint32(8), v.getUint32(4)-v.getUint32(12)];
    }
    return null;
  }

  function section(title){
    const box = el("div", "block");
    box.appendChild(el("h3", "", title));
    const text = el("div", "result"), files = el("div", "ctl");
    box.append(text, files);
    root.appendChild(box);

    const save = (name, bytes) => {
      const a = el("a", "pp-file", name);
      const img = name.endsWith(".jpg");
      const blob = bytes instanceof Blob ? bytes :
        new Blob([bytes], {type: img ? "image/jpeg" : "application/octet-stream"});
      a.href = blobUrl(blob, blob.type);
      a.download = name;
      if(ios) a.addEventListener("click", e => {
        e.preventDefault();
        // without a share sheet: long-press for images, hex text for the rest
        CUPlot.save(blob, name, img ? undefined :
          Array.from(Uint8Array.from(bytes), b=>b.toString(16).padStart(2,"0")).join(""));
      });
      files.appendChild(a);
    };
    const line = (t, cls) => text.appendChild(el("div", cls ? "pp-"+cls : "", clean(t)));
    return {
      line,
      field: (label, value, cls) => line((label+" ").padEnd(26, ".")+" "+value, cls),
      file: save,
      image(name, ext, bytes){
        const holder = el("div");
        box.insertBefore(holder, files);
        save(name, bytes);
        const show = data => {
          const img = el("img", "pp-img");
          img.alt = name;
          img.onerror = () => { holder.textContent = "image not shown, save the file"; };
          img.src = blobUrl(data, "image/jpeg");
          holder.appendChild(img);
        };
        if(ext==="jpg"){ show(bytes); return; }
        const size = sizSize(bytes);
        if(!size || size[0]>4096 || size[1]>4096){ holder.textContent = "image not shown, save the file"; return; }
        decodeJp2(bytes, size[0], size[1])
          .then(canvas=>new Promise((ok, fail) =>
            canvas.toBlob(b=>b ? ok(b) : fail(new Error("JPEG encode failed")), "image/jpeg", 0.95)))
          .then(jpg=>{ show(jpg); save(name.replace(/\.\w+$/, ".jpg"), jpg); })
          .catch(e=>{ console.error(e); holder.textContent = "image not shown ("+clean(e.message)+"), save the file"; });
      }
    };
  }

  const ui = {section, status: t => showResult($("pp_status"), t)};

  wire("pp_read", $("pp_status"), async () => {
    // a remote session forwards every device reply, passport data included
    if(rsessRole) throw new Error("stop the remote session first: peers would receive the passport data");
    clear();
    const file = $("pp_csca").files[0];
    let anchors = null;
    if(file) anchors = EmrtdSod.loadCsca(new Uint8Array(await file.arrayBuffer()));
    await Emrtd.run(request, ui, {
      mrz: $("pp_mrz").value, doc: $("pp_doc").value, dob: $("pp_dob").value,
      expiry: $("pp_exp").value, can: $("pp_can").value, fast: $("pp_fast").checked, anchors
    });
    const failed = !!root.querySelector(".pp-err");
    showResult($("pp_status"), failed ? "Finished with errors, see below." : "Done.", failed ? "err" : "ok");
  });

  $("pp_clear").addEventListener("click", () => {
    clear();
    for(const id of ["pp_mrz","pp_doc","pp_dob","pp_exp","pp_can"]) $(id).value = "";
  });
})();
