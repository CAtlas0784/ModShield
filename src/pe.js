// PE parser เขียนเองด้วย DataView รองรับ PE32 และ PE32+ ถ้าไฟล์เสียจะ throw Error ที่อ่านเข้าใจได้
export function parsePE(buffer) {
  const dv = new DataView(buffer);
  const len = buffer.byteLength;
  const need = (off, n) => {
    if (off < 0 || off + n > len) throw new Error('ไฟล์สั้นหรือเสียกว่าที่ header ระบุ');
  };
  if (len < 2 || dv.getUint16(0, true) !== 0x5a4d) throw new Error('ไม่ใช่ไฟล์ PE (ไม่พบ MZ)');
  need(0, 64);
  const peOff = dv.getUint32(0x3c, true);
  need(peOff, 24);
  if (dv.getUint32(peOff, true) !== 0x00004550) throw new Error('ไม่พบ PE signature');

  const machine = dv.getUint16(peOff + 4, true);
  const numSections = dv.getUint16(peOff + 6, true);
  const optSize = dv.getUint16(peOff + 20, true);
  const characteristics = dv.getUint16(peOff + 22, true);
  const optOff = peOff + 24;
  need(optOff, optSize);
  const magic = dv.getUint16(optOff, true);
  const is64 = magic === 0x20b;
  if (!is64 && magic !== 0x10b) throw new Error('optional header ไม่รู้จัก');
  const ddOff = optOff + (is64 ? 112 : 96);
  const importRva = dv.getUint32(ddOff + 8, true);
  const hasSignature = dv.getUint32(ddOff + 32, true) > 0 && dv.getUint32(ddOff + 36, true) > 0;

  if (numSections > 96) throw new Error('จำนวน section ผิดปกติ');
  const secOff = optOff + optSize;
  need(secOff, numSections * 40);
  const sections = [];
  for (let i = 0; i < numSections; i++) {
    const o = secOff + i * 40;
    let name = '';
    for (let j = 0; j < 8; j++) {
      const c = dv.getUint8(o + j);
      if (!c) break;
      name += String.fromCharCode(c);
    }
    const rawSize = dv.getUint32(o + 16, true);
    const rawPtr = dv.getUint32(o + 20, true);
    const start = Math.min(rawPtr, len);
    const end = Math.min(rawPtr + rawSize, len);
    sections.push({
      name,
      virtualSize: dv.getUint32(o + 8, true),
      virtualAddress: dv.getUint32(o + 12, true),
      rawSize, rawPtr,
      flags: dv.getUint32(o + 36, true),
      entropy: entropy(new Uint8Array(buffer, start, Math.max(0, end - start))),
    });
  }

  const rvaToOff = (rva) => {
    for (const s of sections) {
      const size = Math.max(s.virtualSize, s.rawSize);
      if (rva >= s.virtualAddress && rva < s.virtualAddress + size) return rva - s.virtualAddress + s.rawPtr;
    }
    return -1;
  };
  const cstr = (off) => {
    let s = '';
    for (let i = off; i < len && i - off < 256; i++) {
      const c = dv.getUint8(i);
      if (!c) break;
      s += String.fromCharCode(c);
    }
    return s;
  };

  const imports = [];
  const impOff = importRva ? rvaToOff(importRva) : -1;
  if (impOff >= 0) {
    const step = is64 ? 8 : 4;
    for (let d = impOff, n = 0; n < 512; d += 20, n++) {
      need(d, 20);
      const origThunk = dv.getUint32(d, true);
      const nameRva = dv.getUint32(d + 12, true);
      const firstThunk = dv.getUint32(d + 16, true);
      if (!nameRva && !firstThunk) break;
      const dll = cstr(rvaToOff(nameRva));
      const funcs = [];
      let t = rvaToOff(origThunk || firstThunk);
      for (let k = 0; t >= 0 && k < 4096; k++, t += step) {
        need(t, step);
        const lo = dv.getUint32(t, true);
        const hi = is64 ? dv.getUint32(t + 4, true) : 0;
        if (!lo && !hi) break;
        const ordinal = is64 ? (hi & 0x80000000) : (lo & 0x80000000);
        if (ordinal) { funcs.push('#' + (lo & 0xffff)); continue; }
        const h = rvaToOff(lo);
        if (h >= 0) funcs.push(cstr(h + 2));
      }
      imports.push({ dll, functions: funcs });
    }
  }
  return { machine, is64, hasSignature, isDll: !!(characteristics & 0x2000), sections, imports };
}

export function entropy(bytes) {
  if (!bytes.length) return 0;
  const c = new Array(256).fill(0);
  for (const b of bytes) c[b]++;
  let e = 0;
  for (const n of c) if (n) { const p = n / bytes.length; e -= p * Math.log2(p); }
  return e;
}
