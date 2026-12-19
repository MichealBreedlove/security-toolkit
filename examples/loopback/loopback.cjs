'use strict';
// Node 20+. This lab records only messages exchanged by its own connected sockets.
const assert = require('node:assert/strict');
const dgram = require('node:dgram');
const { once } = require('node:events');
const fs = require('node:fs');
const path = require('node:path');

const LOCAL = '127.0.0.1';
const NAME = 'orders.example.test';
const WAIT_MS = 150;
const labels = NAME.split('.').flatMap(label => [Buffer.from([label.length]), Buffer.from(label)]);
const question = Buffer.concat([...labels, Buffer.from('0000010001', 'hex')]); // A, IN

function dns(id, kind) {
  // This is a fixed test fixture, not a general DNS client or resolver.
  const [flags, answers] = {query: [0x0100, 0], failure: [0x8182, 0], ok: [0x8180, 1]}[kind];
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(flags, 2);
  header.writeUInt16BE(1, 4);
  header.writeUInt16BE(answers, 6);
  // Pointer to the question, A, IN, TTL 60, four address bytes for 192.0.2.45.
  const answer = answers ? Buffer.from('c00c000100010000003c0004c000022d', 'hex') : Buffer.alloc(0);
  return Buffer.concat([header, question, answer]);
}

function makePcap(startUs, observations) {
  // LINKTYPE_WIRESHARK_UPPER_PDU (252). Tag 12 selects the DNS decoder.
  // This wrapper carries the application bytes without fabricated IP/UDP headers.
  const global = Buffer.from('d4c3b2a1020004000000000000000000ffff0000fc000000', 'hex');
  const wrapper = Buffer.from('000c0004646e730000000000', 'hex');
  const chunks = [global];
  for (const event of observations) {
    if (!event.hex) continue;
    const frame = Buffer.concat([wrapper, Buffer.from(event.hex, 'hex')]);
    const timestamp = startUs + event.elapsedUs;
    const record = Buffer.alloc(16);
    record.writeUInt32LE(Math.floor(timestamp / 1e6), 0);
    record.writeUInt32LE(timestamp % 1e6, 4);
    record.writeUInt32LE(frame.length, 8);
    record.writeUInt32LE(frame.length, 12);
    chunks.push(record, frame);
  }
  return Buffer.concat(chunks);
}

async function bind(socket) {
  socket.bind({address: LOCAL, port: 0, exclusive: true});
  await once(socket, 'listening');
}
async function pair(socket, peer) {
  socket.connect(peer.address().port, LOCAL);
  await once(socket, 'connect');
}
async function run() {
  const client = dgram.createSocket('udp4');
  const server = dgram.createSocket('udp4');
  const observations = [];
  try {
    await Promise.all([bind(client), bind(server)]);
    await Promise.all([pair(client, server), pair(server, client)]);
    const startUs = Date.now() * 1000;
    const start = process.hrtime.bigint();
    const elapsedUs = () => Number((process.hrtime.bigint() - start) / 1000n);

    async function exchange(from, to, payload) {
      const received = once(to, 'message', {signal: AbortSignal.timeout(2500)});
      const sent = new Promise((resolve, reject) => {
        from.send(payload, err => err ? reject(err) : resolve());
      });
      const [[bytes, peer]] = await Promise.all([received, sent]);
      const time = elapsedUs();
      assert.equal(peer.address, LOCAL);
      assert.equal(peer.port, from.address().port);
      assert.deepEqual(bytes, payload);
      observations.push({
        elapsedUs: time, receiver: to === server ? 'fixture' : 'client',
        id: '0x' + bytes.subarray(0, 2).toString('hex'), hex: bytes.toString('hex')
      });
    }

    await exchange(client, server, dns(0x5101, 'query'));
    // The fixture deliberately sends nothing for this query.
    const waiting = elapsedUs();
    await assert.rejects(once(client, 'message', {signal: AbortSignal.timeout(WAIT_MS)}),
                         {name: 'AbortError'});
    observations.push({elapsedUs: elapsedUs(), event: 'client deadline', waitedUs: elapsedUs() - waiting});
    await exchange(client, server, dns(0x5102, 'query'));
    await exchange(server, client, dns(0x5102, 'failure'));
    await exchange(client, server, dns(0x5103, 'query'));
    await exchange(server, client, dns(0x5103, 'ok'));

    assert.equal(observations.filter(o => o.hex).length, 5);
    const runDir = fs.mkdtempSync(path.join(__dirname, 'run-'));
    const trace = {name: NAME, startedUtc: new Date(startUs / 1000).toISOString(),
                   configuredDeadlineMs: WAIT_MS, observations};
    fs.writeFileSync(path.join(runDir, 'trace.json'), JSON.stringify(trace, null, 2) + '\n');
    fs.writeFileSync(path.join(runDir, 'dns.pcap'), makePcap(startUs, observations));
    console.log('Five payloads verified on IPv4 loopback. Saved to ' + path.basename(runDir));
  } finally {
    for (const socket of [client, server]) {
      try { socket.close(); } catch (err) { if (err.code !== 'ERR_SOCKET_DGRAM_NOT_RUNNING') throw err; }
    }
  }
}
run().catch(err => { console.error(err.message); process.exitCode = 1; });
