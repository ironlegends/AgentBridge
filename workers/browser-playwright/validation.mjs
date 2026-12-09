/**
 * @typedef {(typeof ACTION_TYPES)[number]} BrowserActionType
 * @typedef {{ [T in BrowserActionType]: { type: T } }[BrowserActionType] &
 *   Partial<Record<'key' | 'files' | 'selector' | 'ref' | 'source_selector' | 'source_ref' | 'target_selector' | 'target_ref', unknown>> & {
 *   url?: string,
 *   wait_until?: 'domcontentloaded' | 'load',
 *   timeout_ms?: number,
 *   value?: string,
 *   text?: string,
 *   delay_ms?: number,
 *   checked?: boolean,
 *   duration_ms?: number,
 *   state?: 'visible' | 'hidden' | 'attached' | 'detached',
 *   exact?: boolean,
 *   delta_x?: number,
 *   delta_y?: number,
 *   direction?: 'back' | 'forward' | 'reload',
 * }} ActionHeader
 * @typedef {ReturnType<typeof validateActions>[number]} BrowserAction
 * @typedef {{
 *   mode: 'full' | 'find',
 *   full_page: boolean,
 *   screenshot: boolean,
 *   max_text_chars: number,
 *   max_interactive_elements: number,
 *   include_console: boolean,
 *   max_console_messages: number,
 *   include_network: boolean,
 *   max_network_events: number,
 *   timeout_ms: number,
 *   find_query?: string,
 *   find_case_sensitive?: boolean,
 *   max_find_results?: number,
 * }} ValidatedSnapshot
 * @typedef {{
 *   headless: boolean,
 *   timeout_ms: number,
 *   url?: string,
 *   viewport?: { width: number, height: number },
 *   profile_id?: string,
 * }} ValidatedStart
 */

// Agent Bridge browser contract. DeskMCP 0.9.17 validation provenance: NOTICE.
export class BrowserError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   * @param {Record<string, unknown>} [details]
   */
  constructor(code, message, details = {}) {
    super(message);
    this.name = 'BrowserError';
    this.code = code;
    this.details = details;
  }
}

/**
 * @param {string} field
 * @param {string} [message]
 * @returns {never}
 */
export const fail = (field, message = 'is invalid') => {
  throw new BrowserError('INVALID_ARGUMENT', `${field} ${message}`);
};

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {Record<string, unknown>}
 */
export function object(value, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail(field, 'must be an object');
  return /** @type {Record<string, unknown>} */ (value);
}

/**
 * @param {unknown} value
 * @param {string} field
 * @param {number} min
 * @param {number} max
 * @returns {string}
 */
export function string(value, field, min, max) {
  if (typeof value !== 'string' || value.length < min || value.length > max) fail(field, `must contain ${min}..${max} characters`);
  return value;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @param {number} min
 * @param {number} max
 * @returns {number}
 */
export function integer(value, field, min, max) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) fail(field, `must be an integer in ${min}..${max}`);
  return value;
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {boolean}
 */
export function boolean(value, field) {
  if (typeof value !== 'boolean') fail(field, 'must be boolean');
  return value;
}

/**
 * @template {string} T
 * @param {unknown} value
 * @param {string} field
 * @param {readonly T[]} choices
 * @returns {T}
 */
export function choice(value, field, choices) {
  if (typeof value !== 'string' || !choices.includes(/** @type {T} */ (value))) fail(field, 'has an unsupported value');
  return /** @type {T} */ (value);
}

/**
 * @param {Record<string, unknown>} value
 * @param {readonly string[]} allowed
 * @param {string} field
 * @returns {void}
 */
export function keys(value, allowed, field) {
  for (const key of Object.keys(value)) if (!allowed.includes(key)) fail(`${field}.${key}`, 'is not supported');
}

/**
 * @param {unknown} value
 * @param {string} [field]
 * @returns {string}
 */
export function httpUrl(value, field = 'url') {
  const raw = string(value, field, 1, 8192);
  if (Buffer.byteLength(raw) > 8192) fail(field, 'exceeds 8192 bytes');
  /** @type {URL} */
  let parsed;
  try { parsed = new URL(raw); } catch { fail(field, 'must be an HTTP(S) URL'); }
  if (!['http:', 'https:'].includes(parsed.protocol)) fail(field, 'must be an HTTP(S) URL');
  return parsed.href;
}

/**
 * @param {unknown} value
 * @param {number} [fallback]
 * @returns {number}
 */
export function timeout(value, fallback = 15000) {
  return value === undefined ? fallback : integer(value, 'timeout_ms', 1000, 60000);
}

const REF = /^(?:f[1-9][0-9]{0,6})*e[1-9][0-9]{0,6}$/u;
export const ACTION_TYPES = Object.freeze(/** @type {const} */ (['goto', 'click', 'hover', 'drag', 'fill', 'type_text', 'set_checked', 'press', 'wait', 'wait_selector', 'wait_url', 'wait_text', 'select', 'set_files', 'download', 'scroll', 'navigation']));
const WAIT_TYPES = new Set(['wait', 'wait_selector', 'wait_url', 'wait_text']);
const ACTION_KEYS = ['type', 'selector', 'ref', 'source_selector', 'source_ref', 'target_selector', 'target_ref', 'url', 'wait_until', 'timeout_ms', 'value', 'text', 'delay_ms', 'checked', 'key', 'duration_ms', 'state', 'exact', 'files', 'delta_x', 'delta_y', 'direction'];

/** @template {string} P
 * @typedef {(Record<`${P}selector`, string> & Partial<Record<`${P}ref`, undefined>>) |
 *           (Record<`${P}ref`, string> & Partial<Record<`${P}selector`, undefined>>)} ActionTarget
 */

/**
 * @template {string} P
 * @template {boolean} O
 * @param {Record<string, unknown>} action
 * @param {P} prefix
 * @param {O} optional
 * @returns {asserts action is ActionTarget<P> | (O extends true ? Partial<Record<`${P}selector` | `${P}ref`, undefined>> : never)}
 */
function target(action, prefix, optional) {
  const selector = action[`${prefix}selector`];
  const ref = action[`${prefix}ref`];
  if (selector !== undefined) string(selector, `${prefix}selector`, 1, 4096);
  if (ref !== undefined && (typeof ref !== 'string' || !REF.test(ref))) fail(`${prefix}ref`);
  if (optional && selector === undefined && ref === undefined) return;
  if ((selector !== undefined) === (ref !== undefined)) fail('target', `requires exactly one of ${prefix}selector or ${prefix}ref`);
}

/** @param {Record<string, unknown>} a @returns {asserts a is ActionHeader} */
function checkActionHeader(a) {
  choice(a.type, 'type', ACTION_TYPES);
  keys(a, ACTION_KEYS, 'action');
  for (const field of ['value', 'text']) if (a[field] !== undefined) string(a[field], field, 0, 65536);
  for (const field of ['checked', 'exact']) if (a[field] !== undefined) boolean(a[field], field);
  if (a.timeout_ms !== undefined) timeout(a.timeout_ms);
  if (a.url !== undefined) httpUrl(a.url);
  if (a.wait_until !== undefined) choice(a.wait_until, 'wait_until', ['domcontentloaded', 'load']);
  if (a.state !== undefined) choice(a.state, 'state', ['visible', 'hidden', 'attached', 'detached']);
  if (a.direction !== undefined) choice(a.direction, 'direction', ['back', 'forward', 'reload']);
  if (a.delay_ms !== undefined) integer(a.delay_ms, 'delay_ms', 0, 250);
  if (a.duration_ms !== undefined) integer(a.duration_ms, 'duration_ms', 0, 30000);
  for (const field of ['delta_x', 'delta_y']) if (a[field] !== undefined) integer(a[field], field, -100000, 100000);
}

// A successful check narrows one field, but does not replace its wire value
// (notably the spelling of a URL). Other accepted fields remain untouched.
/** @template {string} K @template T
 * @param {Record<string, unknown>} a @param {K} key @param {(value: unknown) => T} check
 * @returns {asserts a is Record<K, T>}
 */
function field(a, key, check) { check(a[key]); }

/** @param {Record<string, unknown>} a @returns {asserts a is { files: string[] }} */
function checkFiles(a) {
  if (!Array.isArray(a.files) || a.files.length < 1 || a.files.length > 10) fail('files', 'must contain 1..10 paths');
  for (const file of a.files) string(file, 'files', 1, 4096);
}

/** @param {Record<string, unknown>} a @returns {asserts a is { text: string, state?: 'visible' | 'hidden' }} */
function checkWaitText(a) {
  string(a.text, 'text', 1, 4096);
  if (a.state !== undefined) choice(a.state, 'state', ['visible', 'hidden']);
}

/** @param {unknown} value */
export function validateActions(value) {
  if (!Array.isArray(value) || value.length < 1 || value.length > 20) fail('actions', 'must contain 1..20 actions');
  let mutations = 0;
  const normalized = value.map((raw) => {
    const a = object(raw, 'action');
    checkActionHeader(a);
    switch (a.type) {
      case 'goto': case 'wait_url': field(a, 'url', httpUrl); break;
      case 'click': case 'hover': case 'download': case 'wait_selector': target(a, '', false); break;
      case 'drag': target(a, 'source_', false); target(a, 'target_', false); break;
      case 'fill': target(a, '', false); field(a, 'value', v => string(v, 'value', 1, 65536)); break;
      case 'type_text': target(a, '', false); field(a, 'text', v => string(v, 'text', 0, 65536)); break;
      case 'set_checked': target(a, '', false); field(a, 'checked', v => boolean(v, 'checked')); break;
      case 'press': target(a, '', true); field(a, 'key', v => string(v, 'key', 1, 64)); break;
      case 'wait': field(a, 'duration_ms', v => integer(v, 'duration_ms', 0, 30000)); break;
      case 'wait_text': checkWaitText(a); break;
      case 'select': target(a, '', false); field(a, 'value', v => string(v, 'value', 1, 4096)); break;
      case 'set_files': target(a, '', false); checkFiles(a); break;
      case 'navigation': field(a, 'direction', v => choice(v, 'direction', ['back', 'forward', 'reload'])); break;
    }
    if (!WAIT_TYPES.has(a.type)) mutations++;
    return structuredClone(a);
  });
  if (normalized.some(a => a.type === 'download') && normalized.length !== 1) fail('download', 'must be the only action');
  if (mutations > 1) fail('actions', 'permit at most one state mutation per observation');
  return normalized;
}

/**
 * @param {unknown} input
 * @returns {ValidatedSnapshot}
 */
export function validateSnapshot(input) {
  const a = object(input, 'snapshot');
  const timeoutMs = timeout(a.timeout_ms);
  /** @type {ValidatedSnapshot} */
  const result = {
    mode: choice(a.mode ?? 'full', 'mode', ['full', 'find']),
    full_page: boolean(a.full_page ?? false, 'full_page'),
    screenshot: boolean(a.screenshot ?? true, 'screenshot'),
    max_text_chars: integer(a.max_text_chars ?? 8000, 'max_text_chars', 1, 50000),
    max_interactive_elements: integer(a.max_interactive_elements ?? 100, 'max_interactive_elements', 1, 500),
    include_console: boolean(a.include_console ?? false, 'include_console'),
    max_console_messages: integer(a.max_console_messages ?? 50, 'max_console_messages', 1, 200),
    include_network: boolean(a.include_network ?? false, 'include_network'),
    max_network_events: integer(a.max_network_events ?? 100, 'max_network_events', 1, 500),
    timeout_ms: timeoutMs,
  };
  if (result.mode === 'find') {
    result.find_query = string(a.find_query, 'find_query', 1, 1024);
    result.find_case_sensitive = boolean(a.find_case_sensitive ?? false, 'find_case_sensitive');
    result.max_find_results = integer(a.max_find_results ?? 20, 'max_find_results', 1, 50);
  } else {
    if (a.find_query !== undefined) fail('mode', 'must be find when find_query is supplied');
    if (a.find_case_sensitive !== undefined) boolean(a.find_case_sensitive, 'find_case_sensitive');
    if (a.max_find_results !== undefined) integer(a.max_find_results, 'max_find_results', 1, 50);
  }
  return result;
}

/**
 * @param {unknown} input
 * @returns {ValidatedStart}
 */
export function validateStart(input) {
  const a = object(input, 'start');
  const timeoutMs = timeout(a.timeout_ms);
  /** @type {ValidatedStart} */
  const result = { headless: boolean(a.headless ?? true, 'headless'), timeout_ms: timeoutMs };
  if (a.url !== undefined) result.url = httpUrl(a.url);
  if (a.viewport !== undefined) {
    const vp = object(a.viewport, 'viewport');
    keys(vp, ['width', 'height'], 'viewport');
    result.viewport = { width: integer(vp.width, 'viewport.width', 320, 7680), height: integer(vp.height, 'viewport.height', 240, 4320) };
  }
  if (a.profile_id !== undefined) {
    const profileId = string(a.profile_id, 'profile_id', 1, 64);
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/u.test(profileId) || ['.', '..'].includes(profileId)) fail('profile_id');
    result.profile_id = profileId;
  }
  return result;
}
