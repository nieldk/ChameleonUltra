"use strict";
/* EF.SOD signature check and signer certificate, port of emrtd_sod.py.
 * Verification only, all inputs are public. */
const EmrtdSod = (() => {
  const OID_DATA_HASH = {"1.3.14.3.2.26":"sha1", "2.16.840.1.101.3.4.2.4":"sha224",
    "2.16.840.1.101.3.4.2.1":"sha256", "2.16.840.1.101.3.4.2.2":"sha384", "2.16.840.1.101.3.4.2.3":"sha512"};
  const RSA = "1.2.840.113549.1.1.", RSA_KEY = RSA+"1", RSA_PSS = RSA+"10", MGF1 = RSA+"8";
  const RSA_HASH = {[RSA+"5"]:"sha1", [RSA+"11"]:"sha256", [RSA+"12"]:"sha384", [RSA+"13"]:"sha512", [RSA+"14"]:"sha224"};
  const EC_KEY = "1.2.840.10045.2.1";
  const EC_HASH = {"1.2.840.10045.4.1":"sha1", "1.2.840.10045.4.3.1":"sha224", "1.2.840.10045.4.3.2":"sha256",
    "1.2.840.10045.4.3.3":"sha384", "1.2.840.10045.4.3.4":"sha512"};
  const PRIME_FIELD = "1.2.840.10045.1.1", MESSAGE_DIGEST = "1.2.840.113549.1.9.4";
  const MASTER_LIST = "2.23.136.1.1.2";
  const NAME_ATTRS = {"2.5.4.3":"CN", "2.5.4.5":"serialNumber", "2.5.4.6":"C", "2.5.4.10":"O", "2.5.4.11":"OU"};

  class Unsupported extends Error {}

  const concat = (...parts) => {
    const out = new Uint8Array(parts.reduce((n,p)=>n+p.length, 0));
    let o = 0;
    for(const p of parts){ out.set(p, o); o += p.length; }
    return out;
  };
  const same = (a,b) => a.length===b.length && a.every((v,i)=>v===b[i]);
  const hex = b => Array.from(b, x=>x.toString(16).padStart(2,"0")).join("").toUpperCase();
  const num = b => b.length ? BigInt("0x"+hex(b)) : 0n;
  const bits = n => n ? n.toString(2).length : 0;
  function bytesOf(n, len){
    const out = new Uint8Array(len);
    for(let i=len-1;i>=0;i--){ out[i] = Number(n & 0xFFn); n >>= 8n; }
    return out;
  }

  // WebCrypto has no SHA-224
  function sha224(data){
    const K = [], H = [0xc1059ed8,0x367cd507,0x3070dd17,0xf70e5939,0xffc00b31,0x68581511,0x64f98fa7,0xbefa4fa4];
    for(let n=2; K.length<64; n++){
      let prime = true;
      for(let d=2; d*d<=n; d++) if(n%d===0) prime = false;
      if(prime) K.push((Math.cbrt(n)%1*4294967296)>>>0);
    }
    const len = ((data.length+72)>>>6)<<6, m = new Uint8Array(len), v = new DataView(m.buffer);
    m.set(data); m[data.length] = 0x80;
    v.setUint32(len-8, Math.floor(data.length/0x20000000));
    v.setUint32(len-4, (data.length*8)>>>0);
    const w = new Uint32Array(64), r = (x,n) => (x>>>n)|(x<<(32-n));
    for(let o=0;o<len;o+=64){
      for(let i=0;i<64;i++)
        w[i] = i<16 ? v.getUint32(o+4*i)
          : (r(w[i-2],17)^r(w[i-2],19)^(w[i-2]>>>10)) + w[i-7] + (r(w[i-15],7)^r(w[i-15],18)^(w[i-15]>>>3)) + w[i-16];
      let [a,b,c,d,e,f,g,h] = H;
      for(let i=0;i<64;i++){
        const t1 = (h + (r(e,6)^r(e,11)^r(e,25)) + ((e&f)^(~e&g)) + K[i] + w[i])>>>0;
        const t2 = ((r(a,2)^r(a,13)^r(a,22)) + ((a&b)^(a&c)^(b&c)))>>>0;
        h=g; g=f; f=e; e=(d+t1)>>>0; d=c; c=b; b=a; a=(t1+t2)>>>0;
      }
      [a,b,c,d,e,f,g,h].forEach((x,i)=>H[i]=(H[i]+x)>>>0);
    }
    const out = new Uint8Array(28), dv = new DataView(out.buffer);
    for(let i=0;i<7;i++) dv.setUint32(4*i, H[i]);
    return out;
  }

  async function digest(name, data){
    if(name==="sha224") return sha224(data);
    return new Uint8Array(await crypto.subtle.digest("SHA-"+name.slice(3), data));
  }

  /* [{tag, value, raw}] for a DER buffer; throws if malformed */
  function items(buf){
    const out = [];
    let pos = 0;
    while(pos < buf.length){
      const start = pos, tag = buf[pos++];
      if((tag&0x1F)===0x1F) throw new Error("multi-byte tag");
      if(pos >= buf.length) throw new Error("truncated");
      let length = buf[pos++];
      if(length & 0x80){
        const n = length & 0x7F;
        if(n<1 || n>3 || pos+n > buf.length) throw new Error("bad length");
        length = 0;
        for(let i=0;i<n;i++) length = length*256 + buf[pos++];
      }
      if(pos+length > buf.length) throw new Error("truncated");
      out.push({tag, value:buf.subarray(pos, pos+length), raw:buf.subarray(start, pos+length)});
      pos += length;
    }
    return out;
  }
  const at = (list, i) => {
    const v = list[i<0 ? list.length+i : i];
    if(v===undefined) throw new Error("missing element");
    return v;
  };
  const seq = buf => items(at(items(buf),0).value);

  function oid(value){
    const arcs = [];
    let n = 0;
    for(const b of value){
      n = n*128 + (b&0x7F);
      if(!(b&0x80)){ arcs.push(n); n = 0; }
    }
    const first = Math.min(Math.floor(at(arcs,0)/40), 2);
    return [first, arcs[0]-40*first, ...arcs.slice(1)].join(".");
  }

  /* AlgorithmIdentifier -> {oid, params} */
  function algorithm(item){
    const p = items(item.value);
    return {oid:oid(at(p,0).value), params:p[1]||null};
  }

  function nameOf(value){
    const parts = [];
    for(const rdn of items(value))
      for(const attr of items(rdn.value)){
        const p = items(attr.value), key = at(p,0), val = at(p,1);
        const label = NAME_ATTRS[oid(key.value)];
        if(label) parts.push(label+"="+new TextDecoder(val.tag===0x1E ? "utf-16be" : "utf-8").decode(val.value));
      }
    return parts.join(", ");
  }

  function time(item){
    let t = String.fromCharCode(...item.value);
    if(item.tag===0x17) t = (t.slice(0,2)>="50" ? "19" : "20") + t; // UTCTime, RFC 5280
    return t.slice(0,4)+"-"+t.slice(4,6)+"-"+t.slice(6,8);
  }

  function keyIds(fields){
    let ski = null, aki = null;
    for(const f of fields){
      if(f.tag !== 0xA3) continue;
      for(const ext of seq(f.value)){
        const p = items(ext.value), id = oid(at(p,0).value), body = at(p,-1).value;
        if(id==="2.5.29.14") ski = at(items(body),0).value;
        else if(id==="2.5.29.35") aki = (seq(body).find(x=>x.tag===0x80)||{}).value || null;
      }
    }
    return {ski, aki};
  }

  function certificate(raw){
    const top = seq(raw), tbs = at(top,0), sigAlg = at(top,1), sig = at(top,2);
    let fields = items(tbs.value);
    if(at(fields,0).tag===0xA0) fields = fields.slice(1);
    const [serial,, issuer, validity, subject, spki] = [0,1,2,3,4,5].map(i=>at(fields,i));
    const key = items(spki.value), alg = algorithm(at(key,0));
    const dates = items(validity.value);
    let ids;
    try{ ids = keyIds(fields.slice(6)); }
    catch(e){ ids = {ski:null, aki:null}; }
    return {ski:ids.ski, aki:ids.aki, serial:hex(serial.value), issuer:nameOf(issuer.value),
      subject:nameOf(subject.value), notBefore:time(at(dates,0)), notAfter:time(at(dates,1)),
      keyOid:alg.oid, keyParams:alg.params, key:at(key,1).value.subarray(1),
      tbs:tbs.raw, sigAlg:algorithm(sigAlg), sig:sig.value.subarray(1)};
  }

  function keyType(cert){
    try{
      if(cert.keyOid===RSA_KEY || cert.keyOid===RSA_PSS) return "RSA-"+bits(num(at(seq(cert.key),0).value));
      if(cert.keyOid===EC_KEY) return "EC-"+Math.floor((cert.key.length-1)/2)*8;
    }catch(e){ /* show the OID */ }
    return cert.keyOid;
  }

  /* RSA (RFC 8017) */
  function modpow(b, e, m){
    let r = 1n;
    for(b %= m; e; e >>= 1n){ if(e&1n) r = r*b % m; b = b*b % m; }
    return r;
  }

  function rsaPublic(cert){
    const p = seq(cert.key), n = num(at(p,0).value), e = num(at(p,1).value);
    if(!(bits(n)>=512 && bits(n)<=8192 && e>1n && e < (1n<<64n) && (n&1n)))
      throw new Unsupported("RSA key out of range");
    return {n, e};
  }

  const tlv = (tag, value) => concat([tag, value.length], value);

  function derOid(dotted){
    const a = dotted.split(".").map(Number), out = [];
    for(let arc of [40*a[0]+a[1], ...a.slice(2)]){
      const chunk = [arc % 128];
      while(arc > 127){ arc = Math.floor(arc/128); chunk.unshift(128 + arc%128); }
      out.push(...chunk);
    }
    return Uint8Array.from(out);
  }

  async function rsaPkcs1(cert, sig, data, name){
    const {n, e} = rsaPublic(cert), k = Math.ceil(bits(n)/8);
    if(sig.length!==k || num(sig)>=n) return false;
    const em = bytesOf(modpow(num(sig), e, n), k);
    const h = await digest(name, data);
    const der = derOid(Object.keys(OID_DATA_HASH).find(o=>OID_DATA_HASH[o]===name));
    // rebuild and compare whole blocks, with and without the NULL
    for(const nul of [[5,0], []]){
      const info = tlv(0x30, concat(tlv(0x30, concat(tlv(0x06, der), nul)), tlv(0x04, h)));
      const want = concat([0,1], new Uint8Array(Math.max(0, k-info.length-3)).fill(0xFF), [0], info);
      if(same(em, want)) return true;
    }
    return false;
  }

  async function mgf1(seed, length, name){
    let out = new Uint8Array(0);
    for(let c=0; out.length<length; c++)
      out = concat(out, await digest(name, concat(seed, bytesOf(BigInt(c), 4))));
    return out.subarray(0, length);
  }

  function hashName(oidStr){
    const h = OID_DATA_HASH[oidStr];
    if(!h) throw new Error("unknown hash");
    return h;
  }

  function pssParams(params){
    let name = "sha1", mgfName = "sha1", salt = 20;
    for(const p of (params ? items(params.value) : [])){
      const inner = at(items(p.value),0);
      if(p.tag===0xA0) name = hashName(algorithm(inner).oid);
      else if(p.tag===0xA1){
        const a = algorithm(inner);
        if(a.oid!==MGF1) throw new Unsupported("PSS mask function");
        mgfName = hashName(algorithm(a.params).oid);
      }
      else if(p.tag===0xA2) salt = Number(num(inner.value));
    }
    return {name, mgfName, salt};
  }

  async function rsaPss(cert, sig, data, params){
    const {n, e} = rsaPublic(cert), {name, mgfName, salt} = pssParams(params);
    const k = Math.ceil(bits(n)/8), emBits = bits(n)-1, size = Math.ceil(emBits/8);
    if(sig.length!==k || num(sig)>=n) return false;
    const m = modpow(num(sig), e, n);
    if(m >> BigInt(emBits)) return false;
    const em = bytesOf(m, size), mHash = await digest(name, data), hLen = mHash.length;
    if(size < hLen+salt+2 || em[size-1]!==0xBC) return false;
    const masked = em.subarray(0, size-hLen-1), h = em.subarray(size-hLen-1, size-1);
    const top = 8*size - emBits;
    if(masked[0] >> (8-top)) return false;
    const mask = await mgf1(h, masked.length, mgfName);
    const db = masked.map((v,i)=>v^mask[i]);
    db[0] &= 0xFF >> top;
    const pad = db.length - salt - 1;
    if(db.subarray(0,pad).some(v=>v) || db[pad]!==1) return false;
    return same(await digest(name, concat(new Uint8Array(8), mHash, db.subarray(pad+1))), h);
  }

  /* ECDSA over the curve written out in the certificate */
  const mod = (a, m) => { const r = a % m; return r < 0n ? r+m : r; };
  function inverse(a, m){
    let [r0, r1, t0, t1] = [m, mod(a,m), 0n, 1n];
    while(r1){
      const q = r0/r1;
      [r0, r1] = [r1, r0-q*r1];
      [t0, t1] = [t1, t0-q*t1];
    }
    if(r0!==1n) throw new Error("not invertible");
    return mod(t0, m);
  }

  function point(data, p, a, b){
    const size = Math.ceil(bits(p)/8);
    if(data.length!==2*size+1 || data[0]!==4) throw new Unsupported("EC point format");
    const x = num(data.subarray(1,size+1)), y = num(data.subarray(size+1));
    if(x>=p || y>=p || mod(y*y - x*x*x - a*x - b, p)) throw new Error("point not on curve");
    return [x, y];
  }

  function curve(cert){
    const params = cert.keyParams;
    if(!params || params.tag!==0x30) throw new Unsupported("named EC curve");
    const c = items(params.value), field = items(at(c,1).value);
    if(oid(at(field,0).value)!==PRIME_FIELD) throw new Unsupported("not a prime-field curve");
    const ab = items(at(c,2).value), a = num(at(ab,0).value), b = num(at(ab,1).value);
    const p = num(at(field,1).value), n = num(at(c,4).value);
    if(!(bits(p)>159 && bits(p)<=521 && bits(n)>159 && bits(n)<=521 && (p&1n) && (n&1n)))
      throw new Unsupported("EC parameters out of range");
    return {p, a, b, g:point(at(c,3).value, p, a, b), n};
  }

  function add(P, Q, p, a){
    if(!P) return Q;
    if(!Q) return P;
    let slope;
    if(P[0]===Q[0]){
      if(mod(P[1]+Q[1], p)===0n) return null;
      slope = mod((3n*P[0]*P[0]+a) * inverse(2n*P[1], p), p);
    }else slope = mod((Q[1]-P[1]) * inverse(Q[0]-P[0], p), p);
    const x = mod(slope*slope - P[0] - Q[0], p);
    return [x, mod(slope*(P[0]-x) - P[1], p)];
  }

  function mul(k, P, p, a){
    let r = null;
    for(const bit of k.toString(2)){
      r = add(r, r, p, a);
      if(bit==="1") r = add(r, P, p, a);
    }
    return r;
  }

  async function ecdsa(cert, sig, data, name){
    const {p, a, b, g, n} = curve(cert);
    const q = point(cert.key, p, a, b);
    const rs = seq(sig), r = num(at(rs,0).value), s = num(at(rs,1).value);
    if(!(r>0n && r<n && s>0n && s<n)) return false;
    const h = await digest(name, data);
    const z = num(h) >> BigInt(Math.max(0, h.length*8 - bits(n)));
    const w = inverse(s, n);
    const pt = add(mul(z*w % n, g, p, a), mul(r*w % n, q, p, a), p, a);
    return pt!==null && pt[0] % n === r;
  }

  async function verify(cert, alg, digestName, sig, data){
    if(cert.keyOid===EC_KEY && EC_HASH[alg.oid]) return ecdsa(cert, sig, data, EC_HASH[alg.oid]);
    if(cert.keyOid===RSA_KEY || cert.keyOid===RSA_PSS){
      if(alg.oid===RSA_PSS) return rsaPss(cert, sig, data, alg.params);
      const name = RSA_HASH[alg.oid] || (alg.oid===RSA_KEY ? digestName : null);
      if(name) return rsaPkcs1(cert, sig, data, name);
    }
    throw new Unsupported("signature algorithm "+alg.oid);
  }

  /* {content, certs, signer} from EF.SOD, or null */
  function parse(sod){
    try{
      const outer = at(items(sod),0);
      const contentInfo = seq(outer.tag===0x77 ? outer.value : sod);
      const signed = seq(at(contentInfo,1).value);
      const encap = items(at(signed,2).value);
      const content = at(items(at(encap,1).value),0).value;
      let certs = [];
      for(const s of signed.slice(3,-1))
        if(s.tag===0xA0) certs = items(s.value).filter(x=>x.tag===0x30).map(x=>certificate(x.raw));
      const signer = items(at(items(at(signed,-1).value),0).value);
      return {content, certs, signer};
    }catch(e){ return null; }
  }

  /* {ok: true/false/null, detail, cert}. null = not checked. */
  async function checkSignature(parsed){
    const res = (ok, detail, cert=null) => ({ok, detail, cert});
    try{
      const signer = parsed.signer;
      const digestName = OID_DATA_HASH[algorithm(at(signer,2)).oid];
      if(!digestName) throw new Unsupported("digest algorithm");
      let data = parsed.content, pos = 3;
      if(at(signer,pos).tag===0xA0){ // signed attributes
        const attrs = signer[pos];
        const wanted = await digest(digestName, data);
        let found = null;
        for(const attr of items(attrs.value)){
          const p = items(attr.value);
          if(oid(at(p,0).value)===MESSAGE_DIGEST) found = at(items(at(p,1).value),0).value;
        }
        if(!found || !same(found, wanted)) return res(false, "message digest does not match the hash list");
        data = concat([0x31], attrs.raw.subarray(1)); // signed as SET OF
        pos++;
      }
      const alg = algorithm(at(signer,pos)), sig = at(signer,pos+1).value;
      if(!parsed.certs.length) return res(null, "no certificate in SOD");
      for(const cert of parsed.certs)
        if(await verify(cert, alg, digestName, sig, data)) return res(true, digestName.toUpperCase(), cert);
      return res(false, "does not verify with the certificate in the SOD");
    }catch(e){
      return res(null, e instanceof Unsupported ? "unsupported: "+e.message : "could not parse");
    }
  }

  /* Certificates from a PEM file, one DER certificate, or a CSCA master list.
   * The file is the trust anchor: a master list's own signature is not checked. */
  function loadCsca(data){
    let raws = [];
    const text = new TextDecoder("latin1").decode(data);
    if(text.includes("-----BEGIN CERTIFICATE-----")){
      for(const chunk of text.split("-----BEGIN CERTIFICATE-----").slice(1))
        raws.push(Uint8Array.from(atob(chunk.split("-----END")[0].replace(/\s+/g,"")), c=>c.charCodeAt(0)));
    }else{
      try{
        const outer = seq(data);
        if(at(outer,0).tag!==0x06) raws = [data];
        else{
          const encap = items(at(seq(at(outer,1).value),2).value);
          if(oid(at(encap,0).value)!==MASTER_LIST) throw new Error("not a CSCA master list");
          const listing = seq(at(items(at(encap,1).value),0).value);
          raws = items(at(listing,1).value).map(x=>x.raw);
        }
      }catch(e){ throw new Error("not a certificate or master list"); }
    }
    const certs = [];
    for(const raw of raws){
      try{ certs.push(certificate(raw)); }
      catch(e){ /* one odd entry must not spoil the list */ }
    }
    if(!certs.length) throw new Error("no certificates found");
    return certs;
  }

  /* document signer against the anchors: {ok, detail, csca} */
  async function checkChain(cert, anchors){
    const res = (ok, detail, csca=null) => ({ok, detail, csca});
    let named = anchors.filter(a=>a.subject.toLowerCase()===cert.issuer.toLowerCase());
    if(!named.length) return res(null, "no CSCA for this issuer in the file");
    if(cert.aki){ // one CSCA name is reused across key generations
      named = named.filter(a=>!a.ski || same(a.ski, cert.aki));
      if(!named.length) return res(null, "file lacks the CSCA with key id "+hex(cert.aki));
    }
    let unsupported = null;
    for(const anchor of named){
      try{
        if(await verify(anchor, cert.sigAlg, null, cert.sig, cert.tbs))
          return res(true, named.length+" candidate(s)", anchor);
      }catch(e){
        if(e instanceof Unsupported) unsupported = "unsupported: "+e.message;
      }
    }
    if(unsupported) return res(null, unsupported);
    return res(false, "signer is not signed by any CSCA of this name");
  }

  return {digest, parse, checkSignature, loadCsca, checkChain, keyType};
})();
if(typeof module!=="undefined") module.exports = EmrtdSod;
