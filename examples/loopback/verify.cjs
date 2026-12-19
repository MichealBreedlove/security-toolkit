'use strict';
// Read-only verification of the committed trace or one locally generated run.
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const assert = require('node:assert/strict');

const dir = process.argv[2] || '.';
assert(dir === '.' || /^run-[a-zA-Z0-9_-]{6}$/.test(dir), 'Pass only the local run directory name');
const trace = JSON.parse(readFileSync(join(__dirname, dir, 'trace.json'), 'utf8'));
const pcap = readFileSync(join(__dirname, dir, 'dns.pcap'));
const events = trace.observations;
assert.equal(trace.name, 'orders.example.test');
assert.equal(events.length, 6);
assert.equal(events[1].event, 'client deadline');
assert(events[1].waitedUs > 0 && events[1].waitedUs <= events[2].elapsedUs);
assert(events.every((e, i) => i === 0 || e.elapsedUs >= events[i - 1].elapsedUs));
const rows = events.filter(e => e.hex);
assert.deepEqual(rows.map(r => r.receiver), ['fixture','fixture','client','fixture','client']);
assert.equal(pcap.readUInt32LE(0), 0xa1b2c3d4);
assert.equal(pcap.readUInt32LE(20), 252);
let offset = 24;
for (const [index, row] of rows.entries()) {
  const timeUs = pcap.readUInt32LE(offset) * 1e6 + pcap.readUInt32LE(offset + 4);
  assert.equal(timeUs, Date.parse(trace.startedUtc) * 1000 + row.elapsedUs);
  const size = pcap.readUInt32LE(offset + 8);
  assert.equal(size, pcap.readUInt32LE(offset + 12));
  offset += 16;
  assert.equal(pcap.subarray(offset, offset + 12).toString('hex'), '000c0004646e730000000000');
  const bytes = pcap.subarray(offset + 12, offset + size);
  assert.equal(bytes.toString('hex'), row.hex);
  assert.equal(bytes.readUInt16BE(0), [0x5101, 0x5102, 0x5102, 0x5103, 0x5103][index]);
  assert.equal(row.id, '0x' + bytes.readUInt16BE(0).toString(16));
  assert.equal(bytes.readUInt16BE(2), [0x0100, 0x0100, 0x8182, 0x0100, 0x8180][index]);
  assert.equal(bytes.readUInt16BE(6), index === 4 ? 1 : 0);
  if (index === 4) assert.deepEqual([...bytes.subarray(-4)], [192, 0, 2, 45]);
  offset += size;
}
assert.equal(offset, pcap.length);
console.log('Verified 5 endpoint payloads, 5 observation timestamps and 1 client deadline.');
