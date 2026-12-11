// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import {spawn, spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {createInterface} from 'node:readline';
import test from 'node:test';
import {fileURLToPath} from 'node:url';

const script = fileURLToPath(new URL('./hosted-loopback.mjs', import.meta.url));
const digest = blob => createHash('sha256').update(blob).digest('hex');

test('loopback verifies A/B isolation, revision change, and disable semantics', () => {
  const res = spawnSync(process.execPath, [script], {encoding: 'utf8', timeout: 5000});
  assert.equal(res.status, 0, res.stderr);
  const rows = res.stdout.trim().split('\n').map(JSON.parse);
  assert.equal(rows.length, 12);
  assert.deepEqual(rows.map(r => r.status), [200, 202, 200, 202, 200, 200, 200, 200, 200, 200, 403, 200]);
  const aLists = rows.filter(r => r.label === 'A' && r.method === 'tools/list');
  const bLists = rows.filter(r => r.label === 'B' && r.method === 'tools/list');
  assert.equal(aLists[0].catalogue_sha256, aLists[1].catalogue_sha256);
  assert.notEqual(aLists[2].catalogue_sha256, aLists[0].catalogue_sha256);
  assert.equal(aLists[3].status, 403);
  assert.equal(new Set(bLists.map(r => r.catalogue_sha256)).size, 1);
  assert.ok(bLists.every(r => r.status === 200));
});

test('stdio uses one fixed read-only catalogue and keeps telemetry off stdout', () => {
  const frame = (method, id, params) => ({jsonrpc: '2.0', method, id, params});
  for (const label of ['A', 'B']) {
    const name = 'read_fixture_' + label.toLowerCase() + '_1';
    const input = [
      frame('initialize', 1, {protocolVersion: '2025-11-25'}),
      frame('notifications/initialized'),
      frame('tools/list', 'list-' + label),
      frame('tools/call', 2, {name, arguments: {}}),
    ].map(p => JSON.stringify(p) + '\n').join('');
    const p = spawnSync(process.execPath, [script, '--stdio', label], {input, encoding: 'utf8', timeout: 4000, maxBuffer: 8192});
    assert.equal(p.status, 0, p.stderr);
    const lines = p.stdout.trim().split('\n'), replies = lines.map(JSON.parse);
    assert.equal(replies.length, 3);
    assert.equal(replies[0].result.protocolVersion, '2025-11-25');
    assert.equal(replies[1].id, 'list-' + label);
    assert.deepEqual(replies[1].result.tools.map(t => [t.name, t.annotations.readOnlyHint]), [[name, true]]);
    assert.deepEqual(replies[2].result, {content: [{type: 'text', text: 'fixture only'}]});
    const rows = p.stderr.trim().split('\n').map(JSON.parse);
    assert.deepEqual(rows.map(r => r.label), [label, label, label, label]);
    assert.deepEqual(rows.map(r => r.response_body_bytes), [Buffer.byteLength(lines[0]), 0, Buffer.byteLength(lines[1]), Buffer.byteLength(lines[2])]);
    assert.equal(rows[2].catalogue_sha256, digest(JSON.stringify(replies[1].result)));
  }
  const big = spawnSync(process.execPath, [script, '--stdio', 'A'], {input: ' '.repeat(4097), encoding: 'utf8', timeout: 4000});
  assert.equal(big.status, 2);
  assert.equal(big.stdout, '');
  assert.match(big.stderr, /frame exceeds/);
});

test('serve isolates tokenized endpoints, rotates revision via stdin, and keeps tokens out of logs', async () => {
  const child = spawn(process.execPath, [script, '--serve'], {stdio: ['pipe', 'pipe', 'pipe']});
  const stderrChunks = [];
  child.stderr.on('data', d => stderrChunks.push(d));
  const out = createInterface({input: child.stdout, crlfDelay: Infinity});
  const nextLine = async () => {
    const next = await Promise.race([
      out[Symbol.asyncIterator]().next(),
      new Promise((_, reject) => setTimeout(() => reject(Error('stdout timeout')), 4000))
    ]);
    assert.equal(next.done, false);
    return JSON.parse(next.value);
  };
  try {
    const ready = await nextLine();
    assert.equal(ready.host, '127.0.0.1');
    const base = 'http://' + ready.host + ':' + ready.port;
    const tokA = ready.paths.A.split('/').pop(), tokB = ready.paths.B.split('/').pop();
    assert.match(tokA, /^[0-9a-f]{32}$/);
    assert.match(tokB, /^[0-9a-f]{32}$/);
    assert.notEqual(tokA, tokB);
    const rpc = (path, method, params = {}, id = 1) => fetch(base + path, {
      method: 'POST', headers: {'content-type': 'application/json'},
      body: JSON.stringify({jsonrpc: '2.0', method, params, ...(id === null ? {} : {id})}),
    });
    assert.equal((await rpc('/unknown', 'tools/list')).status, 404);
    assert.equal((await fetch(base + ready.paths.A, {method: 'GET'})).status, 405);
    assert.equal((await rpc(ready.paths.A, 'initialize', {protocolVersion: '2025-11-25'})).status, 200);
    assert.equal((await rpc(ready.paths.A, 'notifications/initialized', {}, null)).status, 202);
    const listA1 = await (await rpc(ready.paths.A, 'tools/list')).json();
    const listB1 = await (await rpc(ready.paths.B, 'tools/list')).json();
    assert.equal(listA1.result.tools[0].name, 'read_fixture_a_1');
    assert.equal(listB1.result.tools[0].name, 'read_fixture_b_1');
    const callA = await (await rpc(ready.paths.A, 'tools/call', {name: 'read_fixture_a_1', arguments: {}})).json();
    assert.deepEqual(callA.result, {content: [{type: 'text', text: 'fixture only'}]});
    child.stdin.write('bump A\n');
    assert.deepEqual(await nextLine(), {cmd: 'bump', label: 'A', revision: 2, enabled: true});
    const listA2 = await (await rpc(ready.paths.A, 'tools/list')).json();
    const listB2 = await (await rpc(ready.paths.B, 'tools/list')).json();
    assert.equal(listA2.result.tools[0].name, 'read_fixture_a_2');
    assert.equal(listB2.result.tools[0].name, 'read_fixture_b_1');
    child.stdin.write('disable A\n');
    assert.deepEqual(await nextLine(), {cmd: 'disable', label: 'A', revision: 2, enabled: false});
    assert.equal((await rpc(ready.paths.A, 'tools/list')).status, 403);
    assert.equal((await rpc(ready.paths.B, 'tools/list')).status, 200);
    child.stdin.write('quit\n');
    assert.deepEqual(await nextLine(), {cmd: 'quit'});
    const exitCode = await Promise.race([
      new Promise(resolve => child.once('exit', resolve)),
      new Promise((_, reject) => setTimeout(() => reject(Error('exit timeout')), 4000))
    ]);
    assert.equal(exitCode, 0);
    const stderrText = Buffer.concat(stderrChunks).toString('utf8');
    assert.ok(!stderrText.includes(tokA) && !stderrText.includes(tokB));
    const telemetry = stderrText.trim().split('\n').map(JSON.parse);
    assert.equal(telemetry.length, 9);
    assert.ok(telemetry.every(r => r.evidence === 'hosted-serve'));
  } finally {
    out.close();
    if (child.exitCode === null && child.signalCode === null) child.kill();
  }
});
