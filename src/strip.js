// แถบ entropy: แบ่งไฟล์เป็นช่วงเท่าๆ กัน วัด entropy (0–8) ของแต่ละช่วง แล้ววาดเป็นแถบสี
// ช่วงที่ entropy สูง (~8) คือข้อมูลที่ถูกบีบอัดหรือเข้ารหัส ส่วนโค้ดและข้อความธรรมดาจะต่ำกว่านั้นมาก
import { entropy } from './pe.js';

export const BARS = 200;
const SAMPLE = 16384;
const MIN_WIN = 1024; // สุ่มอ่านช่วงละไม่เกินนี้ เพื่อให้ไฟล์ใหญ่ยังเร็ว

export function entropyBars(buffer, n = BARS) {
  const len = buffer.byteLength;
  if (!len) return [];
  const count = Math.min(n, len);
  const size = len / count;
  // entropy ของตัวอย่างเล็กมีค่าสูงสุด log2(จำนวนไบต์) ถ้าอ่านน้อยเกินไปข้อมูลสุ่มก็ดูเหมือนต่ำ
  // จึงอ่านอย่างน้อย MIN_WIN ไบต์รอบกึ่งกลางของแต่ละช่วง (ไฟล์ใหญ่ใช้ช่วงเต็มแต่ไม่เกิน SAMPLE)
  const win = Math.min(len, Math.max(MIN_WIN, Math.min(SAMPLE, Math.floor(size))));
  const out = [];
  for (let i = 0; i < count; i++) {
    const mid = Math.floor((i + 0.5) * size);
    const start = Math.max(0, Math.min(len - win, mid - (win >> 1)));
    out.push(entropy(new Uint8Array(buffer, start, win)));
  }
  return out;
}

const hex = (h) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16));
const mix = (a, b, t) => '#' + a.map((v, i) => Math.round(v + (b[i] - v) * t).toString(16).padStart(2, '0')).join('');

// ไล่สีตามค่า entropy: ต่ำ → กลาง (6) → สูง (>=7.4 สีเตือน)
export function ramp(e, stops) {
  const [c0, c1, c2] = stops.map(hex);
  if (e <= 6) return mix(c0, c1, Math.max(0, e) / 6);
  return mix(c1, c2, Math.min(1, (e - 6) / 1.4));
}

const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const fmt = (n) => (n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : (n / 1048576).toFixed(1) + ' MB');

// คืนค่า HTML: แถบสี (SVG ยืดได้) + ป้ายชื่อ section วางตำแหน่งเป็น % (ตัวอักษรไม่เพี้ยนเมื่อหน้าจอแคบ)
export function stripHTML({ bars, size, sections = [], stops }) {
  const W = 1000, bw = W / Math.max(1, bars.length);
  const rects = bars.map((e, i) => `<rect x="${(i * bw).toFixed(2)}" y="0" width="${(bw + 0.6).toFixed(2)}" height="64" fill="${ramp(e, stops)}"><title>${fmt(Math.floor(i * size / bars.length))} · entropy ${e.toFixed(2)}</title></rect>`).join('');
  const secs = [];
  const first = sections.length ? Math.min(...sections.map((s) => s.rawPtr)) : 0;
  if (sections.length && first > 0) secs.push({ name: 'header', from: 0, to: Math.min(first, size) });
  sections.forEach((s) => { if (s.rawSize > 0 && s.rawPtr < size) secs.push({ name: s.name || '(ไม่มีชื่อ)', from: s.rawPtr, to: Math.min(size, s.rawPtr + s.rawSize), e: s.entropy }); });
  const tracks = secs.map((s) => {
    const left = (s.from / size) * 100, w = Math.max(0.4, ((s.to - s.from) / size) * 100);
    return `<span class="seg${s.e > 7.2 ? ' hot' : ''}" style="left:${left.toFixed(2)}%;width:${w.toFixed(2)}%" title="${esc(s.name)} · ${fmt(s.to - s.from)}${s.e != null ? ' · entropy ' + s.e.toFixed(2) : ''}">${esc(s.name)}</span>`;
  }).join('');
  return `<figure class="strip"><div class="strip-bars"><svg viewBox="0 0 ${W} 64" preserveAspectRatio="none" role="img" aria-label="แถบ entropy ของไฟล์ ซ้ายคือต้นไฟล์ ขวาคือท้ายไฟล์ สีแดงคือข้อมูลที่ถูกบีบอัดหรือเข้ารหัส">${rects}</svg></div>${secs.length ? `<div class="strip-secs">${tracks}</div>` : ''}<figcaption><span>0</span><span>${fmt(size)}</span></figcaption></figure>`;
}
