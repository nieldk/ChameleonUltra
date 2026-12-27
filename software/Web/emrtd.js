"use strict";
/* ePassport (ICAO 9303) reading, port of cli_hf_emrtd.py and emrtd_lds.py.
 * No DOM: run() takes a send function and an output sink. */
const Emrtd = (() => {
  const Sod = typeof EmrtdSod!=="undefined" ? EmrtdSod : require("./emrtd_sod.js");

  const CMD = {GET_DEVICE_MODE:1002, CHANGE_DEVICE_MODE:1001,
    READER_APDU:2027, BAC:2029, PACE:2030, SM:2032};
  const HF_TAG_OK = 0x00, HF_TAG_NO = 0x01, SUCCESS = 0x68;
  const EF_CARDACCESS = 0x011C, EF_COM = 0x011E, EF_SOD = 0x011D;
  const SELECT_AID_MRTD = [0x00,0xA4,0x04,0x0C,0x07,0xA0,0x00,0x00,0x02,0x47,0x10,0x01];
  const CHUNK = 21, MAX_CHUNKS = 12, SM_CHUNK = 1024, SM_HEAD = 8;

  const ascii = s => Array.from(s, c=>c.charCodeAt(0));
  const u8 = a => Uint8Array.from(a);
  const hex = b => Array.from(b, x=>x.toString(16).padStart(2,"0")).join("").toUpperCase();
  const swOf = r => r.length>=2 ? (r[r.length-2]<<8 | r[r.length-1]) : null;
  const hex4 = v => v.toString(16).padStart(4,"0").toUpperCase();
  const concat = (a,b) => { const o = new Uint8Array(a.length+b.length); o.set(a); o.set(b, a.length); return o; };

  /* ---- BER/DER ---- */
  function tlvs(buf){
    const out = [];
    let pos = 0;
    while(pos < buf.length){
      let tag = buf[pos++];
      if((tag&0x1F)===0x1F){
        while(pos < buf.length){
          tag = tag*256 + buf[pos++];
          if(!(buf[pos-1]&0x80)) break;
        }
      }
      if(pos >= buf.length) break;
      let length = buf[pos++];
      if(length & 0x80){
        const n = length & 0x7F;
        if(!n || pos+n > buf.length) break;
        length = 0;
        for(let i=0;i<n;i++) length = length*256 + buf[pos++];
      }
      if(pos+length > buf.length) break;
      out.push([tag, buf.subarray(pos, pos+length)]);
      pos += length;
    }
    return out;
  }
  const first = (buf, tag) => { const t = tlvs(buf).find(x=>x[0]===tag); return t ? t[1] : null; };
  const body = data => { const t = tlvs(data)[0]; return t ? t[1] : new Uint8Array(0); };

  /* total length of a file from its first bytes, null if not DER */
  function derTotal(buf){
    if(buf.length < 2) return null;
    if(!(buf[1]&0x80)) return 2 + buf[1];
    const n = buf[1] & 0x7F;
    if(!n || 2+n > buf.length) return null;
    let len = 0;
    for(let i=0;i<n;i++) len = len*256 + buf[2+i];
    return 2 + n + len;
  }

  function oidStr(b){
    if(!b.length) return "";
    const arcs = [Math.floor(b[0]/40), b[0]%40];
    let v = 0;
    for(const x of b.subarray(1)){
      v = v*128 + (x&0x7F);
      if(!(x&0x80)){ arcs.push(v); v = 0; }
    }
    return arcs.join(".");
  }

  /* ---- EF.CardAccess / DG14 ---- */
  const OID_PREFIXES = [["0.4.0.127.0.7.2.2.1","Chip Authentication public key"],
    ["0.4.0.127.0.7.2.2.4","PACE"], ["0.4.0.127.0.7.2.2.3","Chip Authentication"],
    ["0.4.0.127.0.7.2.2.2","Terminal Authentication"]];

  function securityInfos(data){
    const outer = tlvs(data)[0];
    if(!outer || outer[0]!==0x31) return [];
    const infos = [];
    for(const [tag, seq] of tlvs(outer[1])){
      if(tag!==0x30) break;
      const parts = tlvs(seq);
      if(!parts.length || parts[0][0]!==0x06) continue;
      const oid = oidStr(parts[0][1]);
      const hit = OID_PREFIXES.find(([p])=>oid===p || oid.startsWith(p+"."));
      const nums = [];
      for(const [t, v] of parts.slice(1)){
        if(t!==0x02) break;
        nums.push(v.reduce((a,x)=>a*256+x, 0));
      }
      infos.push({oid, oidBytes:parts[0][1], protocol:hit ? hit[1] : null,
        version:nums.length ? nums[0] : null, paramId:nums.length>1 ? nums[1] : null});
    }
    return infos;
  }

  /* ---- keys ---- */
  function checkDigit(s){
    let total = 0;
    for(let i=0;i<s.length;i++){
      const c = s[i];
      const v = c>="0" && c<="9" ? +c : c==="<" ? 0 : c.charCodeAt(0)-55;
      total += v * [7,3,1][i%3];
    }
    return String(((total%10)+10)%10);
  }

  function kmrz(docnum, dob, expiry){
    docnum = docnum.toUpperCase().padEnd(9,"<").slice(0,9);
    return docnum+checkDigit(docnum) + dob+checkDigit(dob) + expiry+checkDigit(expiry);
  }

  async function paceKdf(k, counter, keylen){
    const h = await Sod.digest(keylen===16 ? "sha1" : "sha256", concat(k, [0,0,0,counter]));
    return h.slice(0, keylen);
  }
  const kpiMrz = async (mrz, keylen) => paceKdf(await Sod.digest("sha1", u8(ascii(mrz))), 3, keylen);
  const kpiCan = async (can, keylen) => paceKdf(new TextEncoder().encode(can), 3, keylen);

  function setParity(b){
    const v = b & 0xFE;
    return v | (v.toString(2).split("1").length % 2 ? 1 : 0);
  }
  const desKey = async (seed, counter) =>
    (await Sod.digest("sha1", concat(seed, [0,0,0,counter]))).slice(0,16).map(setParity);

  const PACE_SUITES = {"0.4.0.127.0.7.2.2.4.2.2":16, "0.4.0.127.0.7.2.2.4.2.3":24, "0.4.0.127.0.7.2.2.4.2.4":32};
  const PACE_PARAM_IDS = [null, 12, 13, 15, 16];
  const PACE_OK = 14, BAC_OK = 8;
  const PACE_STEPS = {
    0:"MSE:Set AT: no reply (desync)", 1:"MSE:Set AT failed, SW={sw}",
    2:"GA step 1 (nonce request): no reply (desync)", 3:"GA step 1 failed, SW={sw}",
    4:"GA step 2 (map nonce): no reply (desync)", 5:"GA step 2 failed, SW={sw}",
    6:"Generic Mapping failed, retry",
    7:"GA step 3 (key agreement): no reply (desync)", 8:"GA step 3 failed, SW={sw}",
    9:"document echoed our own ephemeral public key back, retry",
    10:"round-2 shared secret computation failed, retry",
    11:"GA step 4 (mutual authentication): no reply (desync)", 12:"GA step 4 failed, SW={sw}",
    13:"mutual authentication token mismatch: wrong password (check the MRZ fields or CAN), or a transport error",
    15:"cipher suite or curve not supported by this firmware"};
  const BAC_STEPS = {
    0:"SELECT AID: no reply (desync)", 1:"SELECT AID failed, SW={sw}",
    2:"GET CHALLENGE: no reply (desync)", 3:"GET CHALLENGE failed, SW={sw}",
    4:"EXTERNAL AUTHENTICATE: no reply (desync)",
    5:"EXTERNAL AUTHENTICATE failed, SW={sw}: wrong keys (check the MRZ fields), or this document enforces PACE",
    6:"EXTERNAL AUTHENTICATE: M.ICC did not verify against E.ICC",
    7:"EXTERNAL AUTHENTICATE: reply does not echo RND.IFD (desync)"};

  /* ---- device commands ---- */
  function expect(f, what){
    if(f.status===HF_TAG_OK) return true;
    if(f.status===HF_TAG_NO) return false;
    throw new Error(what+": device status 0x"+f.status.toString(16));
  }

  /* {atqb, responses} or null if no tag */
  async function readerApdu(send, apdus){
    const req = [apdus.length];
    for(const a of apdus) req.push(a.length, ...a);
    const f = await send(CMD.READER_APDU, req, 12000);
    if(!expect(f, "APDU exchange")) return null;
    const d = u8(f.data);
    if(d.length < 2) return null;
    let o = 1 + d[0];
    const atqb = d.subarray(1, o), n = d[o++], responses = [];
    for(let i=0;i<n;i++){
      const len = d[o] | (d[o+1]<<8);
      o += 2;
      responses.push(d.subarray(o, o+len));
      o += len;
    }
    return {atqb, responses};
  }

  const selectEf = id => [0x00,0xA4,0x02,0x0C,0x02,id>>8,id&0xFF];
  const readBinary = (off, len) => [0x00,0xB0,(off>>8)&0xFF,off&0xFF,len];

  /* SELECT EF (after prefix APDUs) and READ BINARY without authentication */
  async function readEf(send, prefix, fileId){
    const n = prefix.length;
    const out = {found:false, atqb:null, prefixSw:null, selectSw:null, readSw:null, data:null, truncated:false};
    const resp = await readerApdu(send, [...prefix, selectEf(fileId), readBinary(0, CHUNK)]);
    if(!resp) return out;
    const r = resp.responses;
    out.found = true; out.atqb = resp.atqb;
    if(n && r.length>=n) out.prefixSw = swOf(r[n-1]);
    if(r.length<=n) return out;
    out.selectSw = swOf(r[n]);
    if(out.selectSw!==0x9000 || r.length<=n+1) return out;
    const data0 = r[n+1].slice(0,-2);
    out.readSw = swOf(r[n+1]);
    // 6282: the file ended before Le
    if((out.readSw!==0x9000 && out.readSw!==0x6282) || !data0.length) return out;
    const total = derTotal(data0);
    if(total===null){ out.data = data0; return out; }
    if(total<=data0.length){ out.data = data0.slice(0,total); return out; }

    let more = Math.ceil((total-data0.length)/CHUNK);
    let truncated = more > MAX_CHUNKS;
    more = Math.min(more, MAX_CHUNKS);
    const apdus = [...prefix, selectEf(fileId)];
    for(let off=data0.length, i=0; i<more; i++, off+=CHUNK)
      apdus.push(readBinary(off, Math.min(CHUNK, total-off)));
    let data = data0;
    const resp2 = await readerApdu(send, apdus);
    const r2 = resp2 ? resp2.responses : [];
    if(r2.length<=n || swOf(r2[n])!==0x9000){ out.data = data0; out.truncated = true; return out; }
    for(const x of r2.slice(n+1)){
      if(swOf(x)!==0x9000){ truncated = true; break; }
      data = concat(data, x.subarray(0,-2));
    }
    out.data = data.slice(0,total);
    out.truncated = truncated || data.length<total;
    return out;
  }

  async function sm(send, op, fileId=0, offset=0, length=0){
    const req = [op];
    if(op===2) req.push(fileId>>8, fileId&0xFF, offset>>8, offset&0xFF, length>>8, length&0xFF);
    const f = await send(CMD.SM, req, 15000);
    if(!expect(f, "secure messaging")) return null;
    const d = u8(f.data);
    return d.length>=3 ? {ok:d[0]===1, sw:(d[1]<<8)|d[2], data:d.subarray(3)} : null;
  }

  async function smRead(send, fileId, offset, length){
    const r = await sm(send, 2, fileId, offset, length);
    if(!r) throw new Error("session lost");
    if(!r.ok || r.sw!==0x9000) throw new Error(r.sw ? "SW="+hex4(r.sw) : "no reply or bad MAC");
    if(!r.data.length) throw new Error("empty reply");
    return r.data;
  }

  async function smReadFile(send, fileId, progress){
    let data = (await smRead(send, fileId, 0, SM_HEAD)).slice();
    const total = derTotal(data);
    if(total===null) throw new Error("not a DER file");
    if(total > 0x8000) throw new Error(total+" bytes, over the 32K READ BINARY limit");
    while(data.length < total){
      data = concat(data, await smRead(send, fileId, data.length, Math.min(SM_CHUNK, total-data.length)));
      if(progress) progress(data.length, total);
    }
    return data.slice(0,total);
  }

  /* ---- LDS ---- */
  const DG_NAMES = {1:"Details recorded in MRZ", 2:"Encoded Face", 3:"Encoded Finger(s)",
    4:"Encoded Eye(s)", 5:"Displayed Portrait", 6:"Reserved for Future Use",
    7:"Displayed Signature or Usual Mark", 8:"Data Feature(s)", 9:"Structure Feature(s)",
    10:"Substance Feature(s)", 11:"Additional Personal Detail(s)", 12:"Additional Document Detail(s)",
    13:"Optional Detail(s)", 14:"Security Options", 15:"Active Authentication Public Key Info",
    16:"Person(s) to Notify"};
  const DG_TAGS = {0x61:1,0x75:2,0x63:3,0x76:4,0x65:5,0x66:6,0x67:7,0x68:8,0x69:9,0x6A:10,0x6B:11,
    0x6C:12,0x6D:13,0x6E:14,0x6F:15,0x70:16};
  const DG_EAC = [3,4], DG_SLOW = [2,5,7];
  const DG11_FIELDS = {0x5F0E:"Full name", 0x5F0F:"Other name", 0x5F10:"Personal number",
    0x5F11:"Place of birth", 0x5F2B:"Date of birth", 0x5F42:"Address", 0x5F12:"Telephone",
    0x5F13:"Profession", 0x5F14:"Title", 0x5F15:"Personal summary", 0x5F17:"Other valid TD numbers",
    0x5F18:"Custody information"};
  const DG12_FIELDS = {0x5F19:"Issuing authority", 0x5F26:"Date of issue", 0x5F1A:"Other person",
    0x5F1B:"Endorsements", 0x5F1C:"Tax/exit requirements", 0x5F55:"Personalized at",
    0x5F56:"Personalization system"};
  const IMAGE_TAGS = {0x5F16:"proof_of_citizenship", 0x5F1D:"front", 0x5F1E:"back"};
  const HASH_OIDS = {"2B0E03021A":"sha1", "608648016503040204":"sha224", "608648016503040201":"sha256",
    "608648016503040202":"sha384", "608648016503040203":"sha512"};

  const comDgs = com => Array.from(first(body(com), 0x5C) || [], t=>DG_TAGS[t]).filter(Boolean);

  const rstrip = s => s.replace(/<+$/,"");
  const strip = s => s.replace(/^<+|<+$/g,"");

  function personName(s){
    s = rstrip(s);
    const i = s.indexOf("<<");
    const surname = (i<0 ? s : s.slice(0,i)).replace(/</g," ");
    const given = (i<0 ? "" : s.slice(i+2)).replace(/</g," ").trim();
    return given ? surname+", "+given : surname;
  }

  function date(v, birth, now=new Date()){
    if(!/^\d{6}$/.test(v)) return v;
    const yy = +v.slice(0,2);
    const century = birth ? (yy > now.getFullYear()%100 ? 1900 : 2000) : (yy < 70 ? 2000 : 1900);
    return (century+yy)+"-"+v.slice(2,4)+"-"+v.slice(4);
  }

  const checked = (v, digit) =>
    checkDigit(v)===digit || (digit==="<" && !strip(v)) ? "" : "  (check digit INVALID)";

  function mrzOf(dg1){
    const v = first(body(dg1), 0x5F1F);
    return v ? new TextDecoder().decode(v) : null;
  }

  function printDg1(out, dg1){
    const mrz = mrzOf(dg1);
    if(!mrz || ![72,88,90].includes(mrz.length)){ out.line("no usable MRZ in DG1"); return; }
    const width = {72:36, 88:44, 90:30}[mrz.length];
    for(let i=0;i<mrz.length;i+=width) out.line(mrz.slice(i,i+width));
    out.field("Document type", {P:"Passport", I:"ID card", A:"Residence permit"}[mrz[0]] || "Unknown");
    out.field("Issuing state", mrz.slice(2,5));
    let name, nationality, number, numberCd, dob, sex, expiry, optional;
    if(mrz.length===90){ // TD1
      name = mrz.slice(60,90); nationality = mrz.slice(45,48);
      number = mrz.slice(5,14); numberCd = mrz[14];
      dob = mrz.slice(30,37); sex = mrz[37]; expiry = mrz.slice(38,45);
      optional = [mrz.slice(15,30), mrz.slice(48,59)];
    }else{ // TD3 and TD2 share the second line layout
      const l2 = mrz.slice(width);
      name = mrz.slice(5,width); nationality = l2.slice(10,13);
      number = l2.slice(0,9); numberCd = l2[9];
      dob = l2.slice(13,20); sex = l2[20]; expiry = l2.slice(21,28);
      optional = [mrz.length===88 ? l2.slice(28,-2) : l2.slice(28,-1)];
    }
    out.field("Name", personName(name));
    out.field("Nationality", nationality);
    out.field("Document number", rstrip(number) + checked(number, numberCd));
    out.field("Date of birth", date(dob.slice(0,6), true) + checked(dob.slice(0,6), dob[6]));
    out.field("Sex", {M:"male", F:"female"}[sex] || "unspecified");
    out.field("Date of expiry", date(expiry.slice(0,6), false) + checked(expiry.slice(0,6), expiry[6]));
    for(const v of optional) if(strip(v)) out.field("Optional data", rstrip(v));
  }

  function textValue(tag, value){
    const isDate = tag===0x5F2B || tag===0x5F26;
    // ICAO allows the dates as packed BCD instead of ASCII
    let text = isDate && value.length===4 ? hex(value) : new TextDecoder().decode(value);
    if(isDate && /^\d{8}$/.test(text)) return text.slice(0,4)+"-"+text.slice(4,6)+"-"+text.slice(6);
    if(tag===0x5F0E || tag===0x5F0F) return personName(text);
    return rstrip(text).replace(/<</g,", ").replace(/</g," ");
  }

  function printFields(out, data, names){
    const walk = buf => {
      for(const [tag, value] of tlvs(buf)){
        if(tag===0xA0) walk(value);
        else if(tag===0x5C || tag===0x02 || !value.length) continue;
        else if(IMAGE_TAGS[tag]){
          const label = IMAGE_TAGS[tag].replace(/_/g," ");
          out.field(label[0].toUpperCase()+label.slice(1), "image, "+value.length+" bytes");
          const ext = value[0]===0xFF && value[1]===0xD8 ? "jpg" : "jp2";
          out.image(IMAGE_TAGS[tag]+"."+ext, ext, value);
        }
        else if(names[tag]) out.field(names[tag], textValue(tag, value));
        else out.field("Tag "+tag.toString(16).toUpperCase(), hex(value));
      }
    };
    walk(body(data));
  }

  function indexOf(data, seq, from=0){
    for(let i=data.indexOf(seq[0], from); i>=0; i=data.indexOf(seq[0], i+1))
      if(seq.every((v,j)=>data[i+j]===v)) return i;
    return -1;
  }

  function findImage(data){
    for(const [magic, ext] of [[[0xFF,0xD8,0xFF],"jpg"],
        [[0,0,0,0x0C,0x6A,0x50,0x20,0x20],"jp2"], [[0xFF,0x4F,0xFF,0x51],"j2k"]]){
      const i = indexOf(data, magic);
      if(i>=0) return {ext, image:data.subarray(i)};
    }
    return null;
  }

  const be = (b, i, n) => b.subarray(i,i+n).reduce((a,x)=>a*256+x, 0);

  function imageSize(ext, image){
    if(ext==="jp2"){
      const i = indexOf(image, ascii("ihdr"));
      if(i>=0 && i+12<=image.length) return [be(image,i+8,4), be(image,i+4,4)];
    }else if(ext==="j2k" && image.length>=24){
      const [x, y, xo, yo] = [8,12,16,20].map(i=>be(image,i,4));
      return [x-xo, y-yo];
    }else if(ext==="jpg"){
      let pos = 2;
      while(pos+9<=image.length && image[pos]===0xFF){
        if(image[pos+1]>=0xC0 && image[pos+1]<=0xC3) return [be(image,pos+7,2), be(image,pos+5,2)];
        pos += 2 + be(image,pos+2,2);
      }
    }
    return null;
  }

  function printImage(out, data){
    const found = findImage(data);
    if(!found){ out.line("no image header found"); return null; }
    const kind = {jpg:"JPEG", jp2:"JPEG 2000", j2k:"JPEG 2000 codestream"}[found.ext];
    const size = imageSize(found.ext, found.image);
    out.field("Image", kind+", "+found.image.length+" bytes"+(size ? ", "+size[0]+"x"+size[1] : ""));
    return found;
  }

  const GENDER = {1:"male", 2:"female"};
  const EYES = {1:"black",2:"blue",3:"brown",4:"grey",5:"green",6:"multi-coloured",7:"pink"};
  const HAIR = {1:"bald",2:"black",3:"blonde",4:"brown",5:"grey",6:"white",7:"red"};
  const FEATURES = ["glasses","moustache","beard","teeth visible","blink","mouth open",
    "left eye patch","right eye patch","dark glasses","distorting medical condition"];
  const EXPRESSIONS = {1:"neutral",2:"smile, mouth closed",3:"smile, mouth open",4:"raised eyebrows",
    5:"eyes looking away",6:"squinting",7:"frowning"};
  const IMAGE_TYPES = {0:"basic", 1:"full frontal", 2:"token frontal"};
  const SOURCES = {1:"static photo",2:"digital still camera",3:"scanner",4:"video frame",
    5:"analogue video",6:"digital video"};

  // ISO 19794-5: 0 unspecified, else degrees / 2 with negatives from 181 down
  const angle = c => !(c>0 && c<=180) ? null : c<=91 ? (c-1)*2 : (c-181)*2;

  /* [label, value] from the ISO 19794-5 header in DG2, first face only */
  function faceInfo(data){
    const i = indexOf(data, ascii("FAC\x00010\x00"));
    if(i<0 || i+34>data.length) return [];
    const block = data.subarray(i+14);
    const points = be(block,4,2), infoAt = 20+8*points;
    if(infoAt+12 > block.length) return [];
    const out = [];
    const add = (label, v) => { if(v) out.push([label, v]); };
    add("Gender", GENDER[block[6]]);
    add("Eye colour", EYES[block[7]]);
    add("Hair colour", HAIR[block[8]]);
    const mask = be(block,9,3);
    if(mask&1) add("Features", FEATURES.filter((_,k)=>mask>>(k+1)&1).join(", ") || "none");
    add("Expression", EXPRESSIONS[be(block,12,2)]);
    add("Pose", ["yaw","pitch","roll"].map((n,k)=>[n, angle(block[14+k])])
      .filter(x=>x[1]!==null).map(x=>x[0]+" "+x[1]).join(", "));
    const pts = [];
    for(let n=0;n<points;n++){
      const p = block.subarray(20+8*n, 28+8*n);
      pts.push((p[1]>>4)+"."+(p[1]&15)+"@"+be(p,2,2)+","+be(p,4,2));
    }
    add("Feature points", pts.join(" "));
    const info = block.subarray(infoAt, infoAt+12);
    add("Photo type", IMAGE_TYPES[info[0]]);
    add("Capture source", SOURCES[info[7]]);
    const device = be(info,8,2);
    add("Capture device", device ? "ID "+hex4(device) : null);
    return out;
  }

  /* {name, hashes} from the signed content of EF.SOD, or null */
  function sodHashes(sod){
    const parsed = Sod.parse(sod);
    if(!parsed) return null;
    const lds = first(parsed.content, 0x30);
    if(!lds) return null;
    const seqs = tlvs(lds).filter(x=>x[0]===0x30).map(x=>x[1]);
    if(seqs.length<2) return null;
    const alg = first(seqs[0], 0x06);
    const name = alg && HASH_OIDS[hex(alg)];
    if(!name) return null;
    const hashes = new Map();
    for(const [tag, entry] of tlvs(seqs[1])){
      const n = first(entry, 0x02), digest = first(entry, 0x04);
      if(tag===0x30 && n && n.length && digest && digest.length) hashes.set(be(n,0,n.length), digest);
    }
    return {name, hashes};
  }

  async function printSignature(out, sod, anchors){
    const parsed = Sod.parse(sod);
    const s = await Sod.checkSignature(parsed);
    const word = ok => ok===true ? "OK" : ok===false ? "BAD" : "not checked";
    out.field("SOD signature", word(s.ok)+" ("+s.detail+")", s.ok===false ? "err" : s.ok ? "ok" : "");
    const cert = s.cert || parsed.certs[0];
    if(cert){
      out.field("Signer", cert.subject);
      out.field("Issued by", cert.issuer);
      out.field("Valid", cert.notBefore+" to "+cert.notAfter);
      out.field("Serial", cert.serial);
      out.field("Signer key", Sod.keyType(cert));
    }
    if(!anchors){
      if(s.ok) out.line("signer not checked against a CSCA certificate (add a CSCA file)");
    }else if(!s.ok) out.field("CSCA", "not checked (SOD signature not OK)");
    else{
      const c = await Sod.checkChain(cert, anchors);
      out.field("CSCA", c.ok ? "OK" : word(c.ok)+" ("+c.detail+")", c.ok===false ? "err" : c.ok ? "ok" : "");
      if(c.csca){
        out.field("CSCA valid", c.csca.notBefore+" to "+c.csca.notAfter);
        out.line("revocation (CRL) not checked");
      }
    }
  }

  async function printHashCheck(out, sod, files, anchors){
    const parsed = sodHashes(sod);
    if(!parsed){ out.line("could not parse the hash list", "err"); return; }
    out.field("Hash algorithm", parsed.name.toUpperCase());
    for(const n of [...parsed.hashes.keys()].sort((a,b)=>a-b)){
      if(!files.has(n)){ out.field("EF_DG"+n, "not read"); continue; }
      const got = await Sod.digest(parsed.name, files.get(n));
      const ok = hex(got)===hex(parsed.hashes.get(n));
      out.field("EF_DG"+n, ok ? "hash OK" : "hash MISMATCH", ok ? "ok" : "err");
    }
    for(const n of [...files.keys()].sort((a,b)=>a-b))
      if(!parsed.hashes.has(n)) out.field("EF_DG"+n, "no hash in SOD");
    await printSignature(out, sod, anchors);
  }

  function showDg(out, n, data){
    if(n===1) printDg1(out, data);
    else if(DG_SLOW.includes(n)){
      const found = printImage(out, data);
      if(n===2) for(const [l, v] of faceInfo(data)) out.field(l, v);
      if(found) out.image({2:"face", 5:"portrait", 7:"signature"}[n]+"."+found.ext, found.ext, found.image);
    }else if(n===11) printFields(out, data, DG11_FIELDS);
    else if(n===12) printFields(out, data, DG12_FIELDS);
    else if(n===14){
      for(const i of securityInfos(body(data)))
        out.line((i.protocol || "unrecognized protocol")+"  OID "+i.oid+(i.version!==null ? "  version "+i.version : ""));
    }else out.field("Size", data.length+" bytes");
  }

  /* Read every file that needs no EAC, then check the hashes */
  async function dumpDocument(send, ui, fast, anchors){
    const start = Date.now();
    const r = await sm(send, 1);
    if(!r || !r.ok || r.sw!==0x9000)
      throw new Error("secure SELECT AID failed"+(r && r.sw ? " SW="+hex4(r.sw) : ""));

    const com = await smReadFile(send, EF_COM);
    const dgs = comDgs(com);
    let out = ui.section("EF_COM");
    for(const n of dgs) out.field("EF_DG"+n, DG_NAMES[n]);
    out.file("EF_COM.bin", com);

    ui.status("Reading EF_SOD");
    const sod = await smReadFile(send, EF_SOD);

    const files = new Map();
    for(const n of [...dgs].sort((a,b)=>a-b)){
      const title = "EF_DG"+n+"  "+DG_NAMES[n];
      if(DG_EAC.includes(n) || (fast && DG_SLOW.includes(n))){
        ui.section(title).line(DG_EAC.includes(n) ? "not read, needs Terminal Authentication (EAC)" : "skipped");
        continue;
      }
      const t0 = Date.now();
      ui.status("Reading EF_DG"+n);
      const data = await smReadFile(send, 0x0100+n, (got, total)=>ui.status("Reading EF_DG"+n+"  "+got+"/"+total+" bytes"));
      const elapsed = (Date.now()-t0)/1000;
      files.set(n, data);
      out = ui.section(title);
      showDg(out, n, data);
      if(DG_SLOW.includes(n)) out.field("Read time", elapsed.toFixed(1)+" s");
      out.file("EF_DG"+n+".bin", data);
    }

    ui.status("Checking hashes and signature");
    out = ui.section("EF_SOD  Document Security Object");
    await printHashCheck(out, sod, files, anchors);
    out.file("EF_SOD.bin", sod);
    out.field("Total read time", ((Date.now()-start)/1000).toFixed(1)+" s");
  }

  async function needReader(send){
    const f = await send(CMD.GET_DEVICE_MODE, []);
    if(f.status!==SUCCESS) throw new Error("device status 0x"+f.status.toString(16));
    if(!f.data[0]){
      const c = await send(CMD.CHANGE_DEVICE_MODE, [1]);
      if(c.status!==SUCCESS) throw new Error("device status 0x"+c.status.toString(16));
    }
  }

  async function probeEfCom(send, out){
    const com = await readEf(send, [SELECT_AID_MRTD], EF_COM);
    if(!com.found) out.line("tag lost between the two probes, retry", "err");
    else if(com.prefixSw===null) out.line("SELECT AID got no reply (desync)", "err");
    else if(com.prefixSw!==0x9000) out.line("SELECT AID failed (SW="+hex4(com.prefixSw)+"): not an eMRTD application", "err");
    else if(com.selectSw===null) out.line("SELECT EF_COM got no reply (desync)", "err");
    else if(com.selectSw!==0x9000) out.line("access-protected at SELECT EF (SW="+hex4(com.selectSw)+"): BAC/PACE required, as expected", "ok");
    else if(com.readSw===null) out.line("READ BINARY got no reply (desync)", "err");
    else if(com.readSw!==0x9000 && !com.data) out.line("access-protected (SW="+hex4(com.readSw)+"): BAC/PACE required, as expected", "ok");
    else if(com.data){
      out.line("readable without authentication ("+com.data.length+" bytes), unusual for a real ePassport:");
      out.line(hex(com.data));
    }else out.line("SELECT ok but READ BINARY returned nothing (SW="+hex4(com.readSw)+")", "err");
    return com.found;
  }

  async function runBac(send, ui, mrzInfo){
    const out = ui.section("BAC authentication");
    const kseed = (await Sod.digest("sha1", u8(ascii(mrzInfo)))).slice(0,16);
    const kenc = await desKey(kseed, 1), kmac = await desKey(kseed, 2);
    const rndIfd = crypto.getRandomValues(new Uint8Array(8)), kIfd = crypto.getRandomValues(new Uint8Array(16));
    const f = await send(CMD.BAC, [...kenc, ...kmac, ...rndIfd, ...kIfd], 12000);
    const d = u8(f.data);
    if(!expect(f, "BAC") || d.length < 1 || d.length < 1+d[0]+31){ out.line("tag lost since the probe above, retry", "err"); return; }
    let o = 1 + d[0];
    const result = d[o++];
    const sws = {1:d.subarray(o,o+2), 3:d.subarray(o+2,o+4), 5:d.subarray(o+4,o+6)};
    o += 6;
    const rndIc = d.subarray(o,o+8), kIcc = d.subarray(o+8,o+24);
    if(result!==BAC_OK){
      let step = BAC_STEPS[result] || "unknown result code "+result;
      if(sws[result]) step = step.replace("{sw}", hex(sws[result]));
      out.line("failed at "+step, "err");
      return;
    }
    const seed = kIfd.map((v,i)=>v^kIcc[i]);
    out.line("authenticated", "ok");
    out.field("KSenc", hex(await desKey(seed, 1)));
    out.field("KSmac", hex(await desKey(seed, 2)));
    out.field("SSC", hex(concat(rndIc.subarray(4,8), rndIfd.subarray(4,8))));
    out.line("session keys only: secure messaging for BAC (3DES) is not implemented");
  }

  /* MRZ line 2 takes priority over the three fields. null if none given. */
  function credentials(opts){
    const clean = s => (s||"").replace(/\s+/g,"").toUpperCase();
    const mrz = clean(opts.mrz), doc = clean(opts.doc), dob = clean(opts.dob), expiry = clean(opts.expiry);
    let mrzInfo = null;
    if(mrz){
      if(!/^[A-Z0-9<]{44}$/.test(mrz)) throw new Error("MRZ line 2 must be exactly 44 characters (A-Z, 0-9, <), got "+mrz.length);
      mrzInfo = kmrz(mrz.slice(0,9), mrz.slice(13,19), mrz.slice(21,27));
    }else if(doc || dob || expiry){
      if(!(doc && dob && expiry)) throw new Error("document number, date of birth and expiry must all be given");
      if(!/^[A-Z0-9<]+$/.test(doc)) throw new Error("document number: A-Z, 0-9 and < only");
      if(!/^\d{6}$/.test(dob) || !/^\d{6}$/.test(expiry)) throw new Error("dates must be YYMMDD");
      mrzInfo = kmrz(doc, dob, expiry);
    }
    return {mrzInfo, can:(opts.can||"").trim() || null};
  }

  /* send(cmd, bytes, timeoutMs) -> {status, data}
   * ui: {section(title) -> {line, field, image, file}, status(text)}
   * opts: {mrz, doc, dob, expiry, can, fast, anchors} */
  async function run(send, ui, opts){
    const {mrzInfo, can} = credentials(opts);
    await needReader(send);

    ui.status("Reading EF.CardAccess");
    const pace = await readEf(send, [], EF_CARDACCESS);
    if(!pace.found) throw new Error("no ISO14443-4 tag found (14A or 14B)");

    let infos = null;
    let out = ui.section("EF_CardAccess (PACE)");
    out.field("Interface", pace.atqb.length ? "ISO14443-B" : "ISO14443-A");
    // PACE support unknown: don't go on to BAC
    if(pace.selectSw===null){ out.line("SELECT got no reply (desync)", "err"); return; }
    if(pace.selectSw!==0x9000)
      out.line("not present (SW="+hex4(pace.selectSw)+"): PACE not offered, this document is BAC-only");
    else if(pace.readSw===null){ out.line("READ BINARY got no reply (desync)", "err"); return; }
    else if(!pace.data) out.line("present but unreadable (SW="+hex4(pace.readSw)+")", "err");
    else{
      const found = securityInfos(pace.data);
      if(!found.length) out.line("present but could not be parsed as SecurityInfos ("+pace.data.length+" bytes)", "err");
      else{
        infos = found;
        for(const i of found)
          out.line((i.protocol || "unrecognized protocol")+"  OID "+i.oid
            +(i.version!==null ? "  version "+i.version : "")+(i.paramId!==null ? "  param "+i.paramId : ""), "ok");
      }
      if(pace.truncated) out.line("only "+pace.data.length+" bytes of the file could be read");
    }
    // an incomplete EF.CardAccess may hide a PACE offer: don't go on to BAC
    if(!infos && pace.data && pace.truncated) return;

    const offered = (infos||[]).filter(i=>i.protocol==="PACE");
    const haveCreds = mrzInfo!==null || can!==null;

    // PACE runs from the MF: don't select the LDS1 application first
    if(!(offered.length && haveCreds)){
      ui.status("Probing EF_COM");
      if(!await probeEfCom(send, ui.section("EF_COM (under the LDS1 application)"))) return;
    }
    if(!haveCreds) return;

    // A document that offers PACE never falls back to BAC
    if(!offered.length){
      if(mrzInfo===null) ui.section("BAC authentication").line("no PACE in EF.CardAccess, and a CAN alone has no BAC equivalent: give the MRZ");
      else await runBac(send, ui, mrzInfo);
      return;
    }
    const info = offered.find(i=>PACE_SUITES[i.oid] && PACE_PARAM_IDS.includes(i.paramId));
    if(!info) throw new Error("PACE offered, but only ECDH-GM-AES on NIST P-256/P-384 and brainpoolP256r1/P384r1 is implemented");
    const keylen = PACE_SUITES[info.oid];
    const kpi = mrzInfo!==null ? await kpiMrz(mrzInfo, keylen) : await kpiCan(can, keylen);
    out = ui.section("PACE authentication");
    ui.status(info.paramId===15 || info.paramId===16 ? "PACE: 384-bit curve, this takes several seconds" : "PACE");

    const payload = [...kpi.subarray(0,16), mrzInfo!==null ? 1 : 2, info.paramId!==null ? 1 : 0,
      info.paramId||0, info.oidBytes.length, ...info.oidBytes, 1, ...kpi.subarray(16)];
    const f = await send(CMD.PACE, payload, 30000);
    const d = u8(f.data);
    if(!expect(f, "PACE") || d.length < 1 || d.length < 1+d[0]+11+2*keylen){
      out.line("tag lost since the probe above, retry", "err");
      return;
    }
    let o = 1 + d[0];
    const result = d[o];
    if(result!==PACE_OK){
      const gaIndex = {3:0, 5:1, 8:2, 12:3}[result];
      const at = result===1 ? o+1 : gaIndex!==undefined ? o+3+2*gaIndex : null;
      let step = PACE_STEPS[result] || "unknown result code "+result;
      if(at!==null) step = step.replace("{sw}", hex(d.subarray(at, at+2)));
      out.line("failed at "+step, "err");
      return;
    }
    out.line("authenticated", "ok");
    try{ await dumpDocument(send, ui, !!opts.fast, opts.anchors||null); }
    finally{
      try{ await sm(send, 0); }catch(e){ /* link gone */ }
    }
  }

  return {run, credentials, faceInfo, kmrz, checkDigit};
})();
if(typeof module!=="undefined") module.exports = Emrtd;
