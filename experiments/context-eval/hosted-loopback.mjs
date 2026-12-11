// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import {createHash, randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {createServer, request} from 'node:http';
import {createInterface} from 'node:readline';

const host = '127.0.0.1', version = '2025-11-25', frameLimit = 4096;
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const contexts = {A: {revision: 1, enabled: true}, B: {revision: 1, enabled: true}};
const methods = ['initialize', 'notifications/initialized', 'tools/list', 'tools/call'];

function exchange(label, input, evidence) {
  let rpc;
  try {rpc = JSON.parse(input);} catch {throw Error('Invalid JSON fixture frame');}
  const ctx = contexts[label];
  const method = methods.includes(rpc?.method) ? rpc.method : 'unsupported';
  const tool = {name: 'read_fixture_' + label.toLowerCase() + '_' + ctx.revision,
    description: 'Return a constant from the fixture.',
    inputSchema: {type: 'object', properties: {}, additionalProperties: false},
    annotations: {readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false}};
  const catalogue = {tools: [tool]};
  const id = rpc?.id, validId = Number.isSafeInteger(id) || (typeof id === 'string' && Buffer.byteLength(id) <= 128);
  let status = 200, result, code = -32600;
  if (!ctx.enabled) status = 403;
  else if (rpc?.jsonrpc !== '2.0') status = 400;
  else if (method === 'notifications/initialized' && !Object.hasOwn(rpc, 'id')) status = 202;
  else if (!validId) status = 400;
  else if (method === 'initialize' && typeof rpc.params?.protocolVersion === 'string')
    result = {protocolVersion: version, capabilities: {tools: {}}, serverInfo: {name: 'local-catalogue-probe', version: '1'}};
  else if (method === 'tools/list') result = catalogue;
  else if (method === 'tools/call' && rpc.params?.name === tool.name && JSON.stringify(rpc.params.arguments ?? {}) === '{}')
    result = {content: [{type: 'text', text: 'fixture only'}]};
  else {status = 400; code = method === 'unsupported' ? -32601 : -32602;}
  const body = status === 403 || status === 202 ? '' : JSON.stringify({
    jsonrpc: '2.0', id: validId ? id : null,
    ...(result ? {result} : {error: {code, message: 'Invalid fixture request'}})
  });
  const responseBytes = Buffer.byteLength(body);
  if (responseBytes > frameLimit) throw Error('Fixture reply exceeds 4096 bytes');
  const row = {evidence, at: new Date().toISOString(), label, revision: ctx.revision,
    catalogue_sha256: digest(JSON.stringify(catalogue)), method, status,
    request_body_bytes: input.length, response_body_bytes: responseBytes};
  return {body, row};
}

async function readBody(req) {
  const chunks = [];
  let bytes = 0;
  for await (const chunk of req) {
    bytes += chunk.length;
    if (bytes > frameLimit) return null;
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

function makeServer(resolveLabel, evidence, onRow) {
  return createServer({requestTimeout: 4000}, async (req, res) => {
    const label = resolveLabel(req.url ?? '');
    if (!label) return res.writeHead(404).end();
    if (req.method !== 'POST') return res.writeHead(405, {Allow: 'POST'}).end();
    try {
      const input = await readBody(req);
      if (input === null) return res.writeHead(413).end();
      const {body, row} = exchange(label, input, evidence);
      onRow(row);
      res.writeHead(row.status, {'Content-Type': 'application/json', 'Content-Length': row.response_body_bytes}).end(body);
    } catch {res.writeHead(400).end();}
  });
}

async function closeServer(server) {
  const closed = once(server, 'close');
  server.close();
  server.closeAllConnections();
  await closed;
}

async function stdio(label) {
  let pending = Buffer.alloc(0);
  const append = fragment => {
    if (pending.length + fragment.length > frameLimit) throw Error('Fixture frame exceeds 4096 bytes');
    pending = Buffer.concat([pending, fragment]);
  };
  for await (const chunk of process.stdin) {
    let start = 0, end;
    while ((end = chunk.indexOf(10, start)) !== -1) {
      append(chunk.subarray(start, end));
      const {body, row} = exchange(label, pending, 'synthetic-stdio');
      if (body && !process.stdout.write(body + '\n')) await once(process.stdout, 'drain');
      if (!process.stderr.write(JSON.stringify(row) + '\n')) await once(process.stderr, 'drain');
      pending = Buffer.alloc(0); start = end + 1;
    }
    append(chunk.subarray(start));
  }
  if (pending.length) throw Error('Unterminated fixture frame');
}

async function loopback() {
  const trace = [];
  const server = makeServer(u => Object.hasOwn(contexts, u.slice(1)) ? u.slice(1) : null, 'synthetic-loopback', r => trace.push(r));
  server.listen(0, host);
  await once(server, 'listening');
  try {
    const addr = server.address();
    assert.equal(addr.address, host);
    let id = 0;
    async function post(label, method, params = {}, status = 200) {
      const rpc = {jsonrpc: '2.0', method, params, ...(status === 202 ? {} : {id: ++id})};
      const body = JSON.stringify(rpc);
      const call = request({hostname: host, port: addr.port, path: '/' + label, method: 'POST', agent: false,
        headers: {'content-type': 'application/json', 'content-length': Buffer.byteLength(body)}, signal: AbortSignal.timeout(3000)});
      const event = once(call, 'response'); call.end(body);
      const [response] = await event;
      let text = '';
      for await (const chunk of response.setEncoding('utf8')) text += chunk;
      const row = trace.at(-1);
      assert.equal(response.statusCode, status, label + ' ' + method);
      assert.equal(row.request_body_bytes, Buffer.byteLength(body));
      assert.equal(row.response_body_bytes, Buffer.byteLength(text));
      if (status !== 200) {assert.equal(text, ''); return;}
      const reply = JSON.parse(text);
      assert.equal(reply.id, rpc.id);
      assert.equal(reply.jsonrpc, rpc.jsonrpc);
      return reply.result;
    }
    for (const label of ['A', 'B']) {
      assert.equal((await post(label, 'initialize', {protocolVersion: version, capabilities: {}, clientInfo: {name: 'local-probe', version: '1'}})).protocolVersion, version);
      await post(label, 'notifications/initialized', {}, 202);
    }
    const a1 = await post('A', 'tools/list'), b1 = await post('B', 'tools/list');
    assert.notEqual(a1.tools[0].name, b1.tools[0].name);
    for (const r of [a1, b1]) {assert.equal(r.tools.length, 1); assert.equal(r.tools[0].annotations.readOnlyHint, true);}
    assert.deepEqual(await post('A', 'tools/list'), a1);
    assert.deepEqual(await post('A', 'tools/call', {name: a1.tools[0].name, arguments: {}}), {content: [{type: 'text', text: 'fixture only'}]});
    contexts.A.revision++;
    assert.notEqual((await post('A', 'tools/list')).tools[0].name, a1.tools[0].name);
    assert.deepEqual(await post('B', 'tools/list'), b1);
    contexts.A.enabled = false;
    await post('A', 'tools/list', {}, 403);
    assert.deepEqual(await post('B', 'tools/list'), b1);
    assert.equal(trace.length, id + 2);
    for (const row of trace) process.stdout.write(JSON.stringify(row) + '\n');
  } finally {await closeServer(server);}
}

async function serve(port = 0) {
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw Error('Invalid --port');
  const paths = {A: '/mcp/' + randomBytes(16).toString('hex'), B: '/mcp/' + randomBytes(16).toString('hex')};
  const routes = new Map([[paths.A, 'A'], [paths.B, 'B']]);
  const server = makeServer(u => routes.get(u) ?? null, 'hosted-serve', row => process.stderr.write(JSON.stringify(row) + '\n'));
  server.listen(port, host);
  await once(server, 'listening');
  process.stdout.write(JSON.stringify({host, port: server.address().port, paths}) + '\n');
  const rl = createInterface({input: process.stdin, crlfDelay: Infinity});
  let stopping = false;
  const shutdown = async () => {
    if (stopping) return;
    stopping = true; rl.close();
    await closeServer(server);
  };
  for (const sig of ['SIGINT', 'SIGTERM']) process.once(sig, () => {void shutdown();});
  rl.on('close', () => {void shutdown();});
  for await (const raw of rl) {
    const parts = raw.trim().split(/\s+/).filter(Boolean);
    if (!parts.length) continue;
    const [cmd, label] = parts;
    if (cmd === 'quit' && parts.length === 1) {process.stdout.write(JSON.stringify({cmd: 'quit'}) + '\n'); await shutdown(); break;}
    if (parts.length !== 2 || !Object.hasOwn(contexts, label) || !['bump', 'disable', 'enable'].includes(cmd)) {
      process.stdout.write(JSON.stringify({error: 'Use: bump|disable|enable A|B or quit'}) + '\n'); continue;
    }
    const ctx = contexts[label];
    if (cmd === 'bump') ctx.revision++;
    else ctx.enabled = cmd === 'enable';
    process.stdout.write(JSON.stringify({cmd, label, ...ctx}) + '\n');
  }
}

try {
  const args = process.argv.slice(2);
  if (args.length === 0) await loopback();
  else if (args.length === 2 && args[0] === '--stdio' && Object.hasOwn(contexts, args[1])) await stdio(args[1]);
  else if (args[0] === '--serve' && (args.length === 1 || (args.length === 3 && args[1] === '--port' && /^\d+$/.test(args[2]))))
    await serve(args.length === 3 ? Number(args[2]) : 0);
  else throw Error('Use no arguments for loopback, --stdio A|B, or --serve [--port N]');
} catch (error) {console.error(error.message); process.exitCode = 2;}
