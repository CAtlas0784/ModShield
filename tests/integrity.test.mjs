import assert from 'node:assert/strict';
import { diffSnapshots, takeSnapshot } from '../src/integrity.js';
const f = (path, hash) => ({ path, size: 1, hash });
const before = { files: [f('a.dll', 'h1'), f('b.dll', 'h2'), f('gone.txt', 'h3'), f('x/c.asi', 'h4')] };
const after = { files: [f('a.dll', 'h1'), f('b.dll', 'CHANGED'), f('new.exe', 'h5'), f('x/c.asi', 'h4')] };
const d = diffSnapshots(before, after);
assert.deepEqual(d.added.map((x) => x.path), ['new.exe']);
assert.deepEqual(d.removed.map((x) => x.path), ['gone.txt']);
assert.deepEqual(d.changed.map((x) => x.path), ['b.dll']);
assert.equal(d.unchanged, 2);
assert.equal(diffSnapshots(before, before).changed.length, 0);
const snap = await takeSnapshot([{ path: 'q.bin', file: new Blob(['abc']) }], 'demo');
assert.equal(snap.files[0].hash, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'); // sha256("abc")
console.log('integrity tests passed');
