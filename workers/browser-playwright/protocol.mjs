/**
 * @typedef {'init' | 'start' | 'session' | 'snapshot' | 'reserve_act' | 'cancel_act' | 'act' | 'close'} PrivateMethod
 * @typedef {{
 *   v: 2,
 *   id: string,
 *   method: PrivateMethod,
 *   params: Record<string, unknown>,
 * }} PrivateEnvelope
 * @typedef {{
 *   operation: string,
 *   session_id?: string,
 *   phase: string,
 *   previous_phase?: string,
 *   completed_actions: number,
 *   failed_action_index: number | null,
 *   effect_uncertain: boolean,
 *   session_usable: boolean,
 *   upload_effect_started: boolean,
 * }} BrowserReceipt
 * @typedef {{
 *   v: number,
 *   id: string,
 *   ok: boolean,
 *   receipt: BrowserReceipt,
 *   result?: Record<string, unknown>,
 *   error?: { code: string, message: string, details?: Record<string, unknown> },
 * }} BrowserReply
 */

import { BrowserError, object, keys } from './validation.mjs';

export const PROTOCOL_VERSION = 2;
export const RECEIPT_LIMIT = 16 * 1024;
export const REQUEST_LIMIT = 1024 * 1024;
export const RESPONSE_LIMIT = 48 * 1024 * 1024;
const utf8 = new TextDecoder('utf-8', { fatal: true });

/**
 * @param {unknown} value
 * @returns {PrivateEnvelope}
 */
export function validateEnvelope(value) {
  const envelope = object(value, 'envelope');
  keys(envelope, ['v', 'id', 'method', 'params'], 'envelope');
  if (envelope.v !== PROTOCOL_VERSION) throw new BrowserError('PROTOCOL_VERSION', 'Unsupported private protocol version');
  if (typeof envelope.id !== 'string' || !/^r[1-9][0-9]{0,15}$/u.test(envelope.id)) throw new BrowserError('PROTOCOL_ID', 'Invalid private correlation identifier');
  if (typeof envelope.method !== 'string' || !['init', 'start', 'session', 'snapshot', 'reserve_act', 'cancel_act', 'act', 'close'].includes(envelope.method)) throw new BrowserError('PROTOCOL_METHOD', 'Unsupported private method');
  const params = object(envelope.params, 'params');
  return /** @type {PrivateEnvelope} */ ({
    v: PROTOCOL_VERSION,
    id: envelope.id,
    method: /** @type {PrivateMethod} */ (envelope.method),
    params,
  });
}

/**
 * @param {AsyncIterable<string | Uint8Array>} input
 * @param {number} [limit]
 * @returns {AsyncGenerator<unknown, void, void>}
 */
export async function* readFrames(input, limit = REQUEST_LIMIT) {
  const header = Buffer.alloc(4);
  let headerLength = 0;
  /** @type {Buffer | undefined} */
  let body;
  let bodyLength = 0;
  for await (const incoming of input) {
    const chunk = Buffer.isBuffer(incoming) ? incoming : Buffer.from(incoming);
    let offset = 0;
    while (offset < chunk.length) {
      if (!body) {
        const count = Math.min(4 - headerLength, chunk.length - offset);
        chunk.copy(header, headerLength, offset, offset + count);
        headerLength += count; offset += count;
        if (headerLength !== 4) continue;
        const size = header.readUInt32LE(0);
        if (size === 0 || size > limit) throw new BrowserError('PROTOCOL_LIMIT', 'Private request frame exceeds its byte limit');
        body = Buffer.allocUnsafe(size); bodyLength = 0;
      }
      const count = Math.min(body.length - bodyLength, chunk.length - offset);
      chunk.copy(body, bodyLength, offset, offset + count);
      bodyLength += count; offset += count;
      if (bodyLength === body.length) {
        /** @type {unknown} */
        let message;
        try { message = JSON.parse(utf8.decode(body)); }
        catch { throw new BrowserError('PROTOCOL_JSON', 'Invalid private UTF-8 JSON frame'); }
        body = undefined; bodyLength = 0; headerLength = 0;
        yield message;
      }
    }
  }
  if (headerLength || body) throw new BrowserError('PROTOCOL_TRUNCATED', 'Private frame was truncated at EOF');
}

/**
 * @param {NodeJS.WritableStream} output
 * @param {Uint8Array} bytes
 * @returns {Promise<void>}
 */
function write(output, bytes) {
  return new Promise((resolve, reject) => output.write(bytes, error => error ? reject(error) : resolve()));
}

/**
 * @param {NodeJS.WritableStream} output
 * @param {unknown} value
 * @param {number} [limit]
 * @returns {Promise<void>}
 */
export async function writeFrame(output, value, limit = RESPONSE_LIMIT) {
  const text = JSON.stringify(value), bytes = Buffer.byteLength(text, 'utf8');
  if (!bytes || bytes > limit) throw new BrowserError('PROTOCOL_LIMIT', 'Private response exceeds its byte limit');
  const header = Buffer.alloc(4); header.writeUInt32LE(bytes);
  await write(output, header);
  await write(output, Buffer.from(text, 'utf8'));
}


// Build the effect receipt independently before touching the potentially large view.
// The fallback is still a valid domain reply: no effect is retried to obtain it.
/**
 * @param {BrowserReply} reply
 * @param {number} [limit]
 * @returns {Buffer}
 */
export function encodeReply(reply, limit = RESPONSE_LIMIT) {
  const receiptText = JSON.stringify(reply.receipt);
  if (!receiptText || Buffer.byteLength(receiptText) > RECEIPT_LIMIT) throw new BrowserError('RECEIPT_INVALID', 'Private execution receipt exceeds its independent limit');
  /** @type {BrowserReceipt} */
  const receipt = JSON.parse(receiptText);
  let code = 'RESPONSE_SERIALIZATION_FAILED';
  try {
    const bytes = Buffer.from(JSON.stringify({ ...reply, receipt }), 'utf8');
    if (bytes.length <= limit) return bytes;
    code = 'RESPONSE_LIMIT';
  } catch { /* A completed effect is described by the separately serialized receipt. */ }
  receipt.previous_phase = receipt.phase;
  receipt.phase = 'serialize_response';
  const failure = { v: PROTOCOL_VERSION, id: reply.id, ok: false, receipt,
    error: { code, message: 'Browser response could not be serialized within its byte budget',
      details: { session_usable: receipt.session_usable, completed_actions: receipt.completed_actions, phase: receipt.phase } } };
  const bytes = Buffer.from(JSON.stringify(failure), 'utf8');
  if (bytes.length > limit) throw new BrowserError('RECEIPT_INVALID', 'Private fallback receipt exceeds its byte limit');
  return bytes;
}

/**
 * @param {NodeJS.WritableStream} output
 * @param {BrowserReply} reply
 * @returns {Promise<void>}
 */
export async function writeReply(output, reply) {
  const bytes = encodeReply(reply), header = Buffer.alloc(4);
  header.writeUInt32LE(bytes.length);
  await write(output, header); await write(output, bytes);
}
