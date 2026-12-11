// SPDX-License-Identifier: Apache-2.0
// Dedicated Gemini Web assignment sender for iab (default) or explicit chrome (no navigation, tab creation, or model switch).
import { createHash } from 'node:crypto';

/** @typedef {DispatchGemini.Tab} GeminiTab */
/** @typedef {Record<string, unknown>} InputRecord */

const CONNECTOR = 'Agent Bridge Workstation';
const THREAD_URL_RE = /^https:\/\/gemini\.google\.com(?:\/u\/\d+)?\/app\/([A-Za-z0-9_-]+)$/;
const MODEL_RE = /^(?:Ouvrir le s[eé]lecteur de mode,\s*actuellement\s+Neon\s+[EÉ]lev[eé]|Open mode picker,\s*currently\s+Neon\s+High)$/i;
const NEON_PICKER_BTN_RE = /^(?:Ouvrir le sélecteur de mode,\s*actuellement\s+Neon(?:\s+(?:Faible|Bas|Moyen))?|Open mode picker,\s*currently\s+Neon(?:\s+(?:Low|Medium))?)$/i;
const NEON_RADIO_RE = /\b4\s+Neon\b/i;
const EFFORT_MENU_RE = /^(?:Niveau de réflexion|Thinking level|Reasoning level)$/i;
const HIGH_EFFORT_RADIO_RE = /^(?:Élevé(?:\s+Très poussé)?|High(?:\s+.*)?)$/i;
const RESTORE_WAIT_MS = 3000;
const COMPOSER_RE = /text entry area \(settable\) Description: (?:Saisissez un prompt pour Gemini|Enter a prompt for Gemini|Enter a prompt here|Ask Gemini)\b/;
const CHIP_VALUE_RE = /Value:.*Agent Bridge Workstation/;
const USER_HEADING_RE = /^\s*(?:-\s+)?['"]?heading\b.*(?:Vous avez dit|You said)/i;
const TURN_EXIT_RE = /^\s*(?:-\s+)?['"]?(?:heading\b|textbox\b|text entry area\b|navigation\b|contentinfo\b|complementary\b)/i;
const DIFF_MODEL_BANNER_RE = /(?:Un autre mod[eè]le a [eé]t[eé] utilis[eé] pour cette r[eé]ponse(?:\.\s*Cela n['’]a pas [eé]t[eé] comptabilis[eé] dans votre limite\.?)?|(?:A different|Another) model was used for this response(?:\.\s*(?:This|It) (?:didn['’]t|did not|was not) count(?:ed)? toward your limit\.?)?)/i;
const DEMAND_BANNER_RE = /(?:Pro est actuellement tr[eè]s demand[eé]|Pro is currently in high demand|Pro is experiencing high demand)/i;
const HYDROGEN_HIGH_RE = /^(?:Ouvrir le s[eé]lecteur de mode,\s*actuellement\s+Hydrogen\s+[EÉ]lev[eé]|Open mode picker,\s*currently\s+Hydrogen\s+High)$/i;
const HYDROGEN_ANY_RE = /^(?:Ouvrir le s[eé]lecteur de mode,\s*actuellement\s+Hydrogen(?:\s+.+)?|Open mode picker,\s*currently\s+Hydrogen(?:\s+.+)?)$/i;
const ANY_PICKER_BTN_RE = /^(?:Ouvrir le s[eé]lecteur de mode,\s*actuellement\b|Open mode picker,\s*currently\b)/i;
const AX_PICKER_LINE_RE = /^\s*\d+\s+(?:pop\s+up\s+)?button((?:\s+\([^)]*\))*)\s+(?:Description:\s*(.+?)(?:,\s*(?:Secondary Actions|Actions|Value|Role Description):.*)?|"([^"]+)")\s*$/i;
const AX_INACTIVE_RE = /\b(?:hidden|invisible|disabled|unavailable|offscreen)\b/i;
const SIGN_IN_BTN_RE = /^(?:se connecter|sign in)$/i;
const CONSENT_BTN_RE = /^(?:toujours autoriser|always allow|autoriser une fois|allow once|autoriser cet outil|allow this tool)$/i;
const STOP_BTN_RE = /^(?:interrompre la réponse|arrêter la réponse|arrêter la génération|arrêter|stop response|stop generating|stop)$/i;
// Motifs des avis de quota de Gemini Web (anglais et français).
// ATTENTION : ces motifs reprennent des libellés connus ou plausibles ; ils n'ont pas encore été
// vérifiés sur l'interface réelle. Corriger ces seules listes quand le vrai libellé sera relevé.
// Chaque motif s'applique à un texte déjà normalisé par normalizeQuotaText (espaces insécables
// ramenées à une espace simple, apostrophes typographiques ramenées à « ' », blancs compactés).
// Aucun motif ne se contente du mot « limit » / « limite » seul : chacun exige une tournure
// complète (« You've reached your … limit », « limit resets », « 0 remaining », etc.).
// Garde Unicode : « limit » / « limite » n'est jamais précédé d'une lettre ou d'un chiffre
// (`\b` ASCII verrait une frontière dans « dé|limite »).
// Cette liste sert aux zones globales de l'interface (alertes, statuts, snackbars hors du fil).
export const GEMINI_QUOTA_NOTICE_PATTERNS = Object.freeze([
  // « You've reached your limit », « You have reached your Pro limit », « You've hit your usage limit ».
  /(?<![\p{L}\d])you(?:'ve| have) (?:reached|hit|used up|run out of) (?:your|the) (?:[\p{L}\d.+-]+ ){0,4}?(?<![\p{L}\d])(?:limit|quota)s?(?![\p{L}\d])/iu,
  // « Your limit resets at 3 PM », « limits will reset tomorrow ».
  /(?<![\p{L}\d])limits? (?:will )?resets?(?![\p{L}\d])/iu,
  // « Usage limit reached », « Daily limit exceeded » (un qualificatif est obligatoire).
  /(?<![\p{L}\d])(?:usage|daily|message|prompt|rate) (?<![\p{L}\d])limit (?:reached|exceeded)(?![\p{L}\d])/iu,
  // « 0 remaining », « 0 prompts left » (ni « 10 remaining », ni « 1.0 remaining »).
  /(?<![\p{L}\d_.,])0 (?:(?:prompts?|messages?|requests?|uses?|queries|credits?) )?(?:remaining|left)(?![\p{L}\d])/iu,
  // « Vous avez atteint votre limite », « Vous avez atteint la limite quotidienne », « … épuisé votre quota ».
  /(?<![\p{L}\d])vous avez (?:atteint|[ée]puis[ée]|utilis[ée]) (?:votre|vos|la|les) (?:[\p{L}\d.+'-]+ ){0,4}?(?<![\p{L}\d])(?:limites?|quotas?)(?![\p{L}\d])/iu,
  // « Votre limite sera réinitialisée le 12 déc. », « limite … réinitialis… » (écart borné à 6 mots).
  /(?<![\p{L}\d])limites? (?:\S+ ){0,6}?r[ée]initialis[ée]/iu,
  // « Limite atteinte », « Limite quotidienne atteinte », « Limite d'utilisation atteinte ».
  /(?<![\p{L}\d])limite (?:quotidienne |d'utilisation |de messages |de requ[êe]tes )?atteinte(?![\p{L}\d])/iu,
  // « 0 restant », « 0 requêtes restantes ».
  /(?<![\p{L}\d_.,])0 (?:(?:requ[êe]tes?|messages?|prompts?|utilisations?|cr[ée]dits?) )?restante?s?(?![\p{L}\d])/iu,
]);
// Sous-ensemble strict appliqué au tour marqué (réponse du modèle et bandeaux du tour). La réponse
// peut contenir de la prose du modèle ou des résultats d'outils (« 0 remaining », « rate limit
// exceeded », « the rate limit resets »…) : seule une tournure possessive adressée à l'utilisateur
// compte (« you've reached your … limit », « vous avez atteint votre … limite »), jamais « the » / « la ».
export const GEMINI_TURN_QUOTA_NOTICE_PATTERNS = Object.freeze([
  /(?<![\p{L}\d])you(?:'ve| have) (?:reached|hit|used up|run out of) your (?:[\p{L}\d.+-]+ ){0,4}?(?<![\p{L}\d])(?:limit|quota)s?(?![\p{L}\d])/iu,
  /(?<![\p{L}\d])vous avez (?:atteint|[ée]puis[ée]|utilis[ée]) (?:votre|vos) (?:[\p{L}\d.+'-]+ ){0,4}?(?<![\p{L}\d])(?:limites?|quotas?)(?![\p{L}\d])/iu,
]);
// Longueur maximale (après normalisation) d'un texte considéré comme avis de quota : un avis est
// court, alors qu'une vraie réponse du modèle qui parlerait de limites serait bien plus longue.
export const GEMINI_QUOTA_NOTICE_MAX_CHARS = 600;
// Zones globales (hors fil) inspectées avant l'envoi : alertes, statuts et snackbars Material.
const QUOTA_NOTICE_ROLES = /** @type {const} */ (['alert', 'status']);
const QUOTA_NOTICE_SNACKBAR_SELECTOR = 'mat-snack-bar-container, .mat-mdc-snack-bar-container';
const QUOTA_NOTICE_MAX_ELEMENTS = 20;
// Longueur brute au-delà de laquelle un texte est marqué « long » dans la page (jamais un avis).
const QUOTA_NOTICE_MAX_RAW_CHARS = 8000;
const POST_ENTER_ATTEMPTS = 6;
const POST_ENTER_POLL_MS = 300;
const MENU_POLL_ATTEMPTS = 27;
const MENU_POLL_MS = 150;
const IDLE_POLL_MS = 1000;
const MAX_IDLE_WAIT_MS = 180000;
const MAX_IDLE_ATTEMPTS = 180;

/** @param {DispatchGemini.SendResult['status']} status @param {string} reasonCode @param {Partial<Pick<DispatchGemini.SendResult, 'deduped' | 'threadHash' | 'modelRestored'>>} [extra] @returns {DispatchGemini.SendResult} */
const outcome = (status, reasonCode, extra = {}) => ({
  status, ok: status === 'submitted', uncertain: status === 'uncertain',
  sendBoundaryCrossed: status === 'uncertain' || (status === 'submitted' && !extra.deduped),
  reasonCode, ...extra,
});

/** @param {number} ms @returns {Promise<void>} */
const defaultSleep = (ms) => (ms > 0 ? new Promise((r) => setTimeout(r, ms)) : Promise.resolve());
/** @param {unknown} s @returns {string} */
const normalizeWs = (s) => String(s || '').replace(/\u00a0/g, ' ').replace(/\s+/g, ' ').trim();
/**
 * Normalise un texte avant comparaison aux motifs de quota : espaces insécables (U+00A0, U+202F,
 * U+2007) et fines ramenées à une espace, apostrophes typographiques ramenées à « ' ».
 * @param {unknown} s @returns {string}
 */
const normalizeQuotaText = (s) => normalizeWs(String(s || '').replace(/[\u00a0\u2007\u2009\u202f]/g, ' ').replace(/[\u2018\u2019\u02bc\u2032]/g, "'"));

/**
 * Applique une liste de motifs à un texte normalisé. Un texte vide ou plus long que
 * GEMINI_QUOTA_NOTICE_MAX_CHARS n'est jamais un avis.
 * @param {unknown} text @param {readonly RegExp[]} patterns @returns {boolean}
 */
function matchesQuotaPatterns(text, patterns) {
  const norm = normalizeQuotaText(text);
  if (!norm || norm.length > GEMINI_QUOTA_NOTICE_MAX_CHARS) return false;
  return patterns.some((re) => re.test(norm));
}

/**
 * Indique si un texte visible d'une zone globale (alerte, statut, snackbar) est un avis de quota
 * Gemini (motifs GEMINI_QUOTA_NOTICE_PATTERNS).
 * @param {unknown} text @returns {boolean}
 */
export function isGeminiQuotaNotice(text) {
  return matchesQuotaPatterns(text, GEMINI_QUOTA_NOTICE_PATTERNS);
}

/**
 * Indique si un texte lu dans le tour marqué est un avis de quota (sous-ensemble strict
 * GEMINI_TURN_QUOTA_NOTICE_PATTERNS, pour ne pas confondre la prose du modèle ou un résultat d'outil).
 * @param {unknown} text @returns {boolean}
 */
export function isGeminiTurnQuotaNotice(text) {
  return matchesQuotaPatterns(text, GEMINI_TURN_QUOTA_NOTICE_PATTERNS);
}

/**
 * Fonction exécutée dans la page par `evaluateAll` : lecture immédiate, sans aucune attente
 * Playwright. Ne retient que les éléments visibles (et, si demandé, hors `.conversation-container`),
 * au plus `opts.max` éléments retenus. Doit rester autonome (sérialisée vers la page).
 * @param {DispatchGemini.PageElement[]} els
 * @param {{ skipConversation: boolean, max: number, maxRaw: number }} opts
 * @returns {DispatchGemini.NoticeRead[]}
 */
const readVisibleNoticeTexts = (els, opts) => {
  /** @param {DispatchGemini.PageElement | null | undefined} el @returns {boolean} */
  const hasArea = (el) => {
    const r = el && typeof el.getBoundingClientRect === 'function' ? el.getBoundingClientRect() : null;
    return Boolean(r && r.width > 0 && r.height > 0);
  };
  /** @type {DispatchGemini.NoticeRead[]} */
  const out = [];
  for (const el of Array.isArray(els) ? els : []) {
    if (out.length >= opts.max) break;
    try {
      if (typeof el.checkVisibility === 'function' && !el.checkVisibility({ visibilityProperty: true })) continue;
      // Élément sans boîte propre (par ex. `display: contents`) : visible si un enfant direct l'est.
      const visible = hasArea(el) || Array.from(el.children || []).some(hasArea);
      if (!visible) continue;
      if (opts.skipConversation && typeof el.closest === 'function' && el.closest('.conversation-container')) continue;
      const raw = typeof el.innerText === 'string' ? el.innerText : el.textContent;
      const text = typeof raw === 'string' ? raw : '';
      out.push(text.length > opts.maxRaw ? { text: '', long: true } : { text, long: false });
    } catch {}
  }
  return out;
};

/**
 * Lit sans attendre les textes visibles d'un locator via `evaluateAll`. Renvoie null (repli sûr :
 * aucun avis) quand la méthode manque, échoue ou renvoie une forme inattendue ; `innerText()` et
 * `isVisible()` ne sont jamais appelés, pour ne pas attendre un élément éphémère.
 * @param {DispatchGemini.Locator | null | undefined} loc @param {boolean} skipConversation
 * @returns {Promise<DispatchGemini.NoticeRead[] | null>}
 */
async function readVisibleTexts(loc, skipConversation) {
  if (!loc || typeof loc.evaluateAll !== 'function') return null;
  try {
    const res = await loc.evaluateAll(readVisibleNoticeTexts, {
      skipConversation, max: QUOTA_NOTICE_MAX_ELEMENTS, maxRaw: QUOTA_NOTICE_MAX_RAW_CHARS,
    });
    if (!Array.isArray(res)) return null;
    return res.slice(0, QUOTA_NOTICE_MAX_ELEMENTS)
      .filter((r) => isRecord(r) && typeof r.text === 'string' && typeof r.long === 'boolean');
  } catch {
    return null;
  }
}

/**
 * Indique si l'un des éléments visibles d'un locator (hors du fil de conversation) est un avis de quota.
 * @param {DispatchGemini.Locator | null | undefined} loc @returns {Promise<boolean>}
 */
async function locatorHasQuotaNotice(loc) {
  const items = await readVisibleTexts(loc, true);
  return Boolean(items?.some((r) => !r.long && isGeminiQuotaNotice(r.text)));
}

/**
 * Cherche un avis de quota visible hors du fil (alerte, statut ou snackbar) qui empêche d'envoyer.
 * Lecture seule : ne clique jamais sur un bouton d'offre ou de mise à niveau. Toute erreur de
 * lecture vaut « pas d'avis » pour ne pas inventer de quota.
 * @param {GeminiTab} tab @returns {Promise<boolean>}
 */
async function hasGlobalQuotaNotice(tab) {
  for (const role of QUOTA_NOTICE_ROLES) {
    try {
      if (await locatorHasQuotaNotice(tab.playwright.getByRole(role))) return true;
    } catch {}
  }
  try {
    if (typeof tab.playwright.locator === 'function' &&
      (await locatorHasQuotaNotice(tab.playwright.locator(QUOTA_NOTICE_SNACKBAR_SELECTOR)))) return true;
  } catch {}
  return false;
}

/** @param {unknown} value @returns {value is InputRecord} */
function isRecord(value) {
  return value !== null && typeof value === 'object';
}

/** @param {unknown} value @returns {value is number} */
function isSafeInteger(value) {
  return Number.isSafeInteger(value);
}

/** @param {string} marker @returns {RegExp} */
function makeMarkerTokenRe(marker) {
  const escaped = marker.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`(?:^|[^A-Za-z0-9_:-])${escaped}(?=$|[^A-Za-z0-9_:-])`);
}

/** @param {unknown} threadUrl @returns {string | null} */
function hashGeminiThreadUrl(threadUrl) {
  const m = typeof threadUrl === 'string' ? threadUrl.match(THREAD_URL_RE) : null;
  return m ? createHash('sha256').update(m[1]).digest('hex') : null;
}

/** @returns {DispatchGemini.ModelEvidence} */
const unknownModelEvidence = () => ({
  substitution: 'unknown', demandNotice: false, subsequentSelector: 'unknown', turnMatched: false, isLastTurn: false,
  quotaNotice: 'unknown',
});

/**
 * Lit, sans attendre, la réponse visible du tour qui porte le marqueur (`:scope > model-response`
 * et `:scope > model-response-disclaimers`, jamais `user-query`) et dit si c'est un avis de quota.
 * Ce texte peut contenir de la prose du modèle ou des résultats d'outils : seul le sous-ensemble
 * strict GEMINI_TURN_QUOTA_NOTICE_PATTERNS s'y applique.
 * Renvoie 'unknown' si aucun contenu visible et lisible n'a pu être lu.
 * @param {DispatchGemini.Locator} turn @returns {Promise<DispatchGemini.QuotaNotice>}
 */
async function readTurnQuotaNotice(turn) {
  let readAny = false;
  for (const sel of [':scope > model-response', ':scope > model-response-disclaimers']) {
    let items = null;
    try { items = await readVisibleTexts(turn?.locator?.(sel), false); } catch {}
    for (const r of items || []) {
      if (!r.long && !normalizeQuotaText(r.text)) continue;
      readAny = true;
      if (!r.long && isGeminiTurnQuotaNotice(r.text)) return true;
    }
  }
  return readAny ? false : 'unknown';
}

/** @param {GeminiTab} tab @returns {Promise<DispatchGemini.PickerMode>} */
async function observePickerMode(tab) {
  if ((await hasRoleElement(tab, 'button', HYDROGEN_HIGH_RE)) === true) return 'hydrogen_high';
  if ((await hasRoleElement(tab, 'button', HYDROGEN_ANY_RE)) === true) return 'hydrogen_other';
  if ((await hasRoleElement(tab, 'button', MODEL_RE)) === true) return 'neon_high';
  if ((await hasRoleElement(tab, 'button', NEON_PICKER_BTN_RE)) === true) return 'neon_other_effort';
  if ((await hasRoleElement(tab, 'button', ANY_PICKER_BTN_RE)) === true) return 'other_mode';
  return 'unknown';
}

/** @template T @param {(attempt: number) => Promise<T | null | false>} fn @param {number} attempts @param {number} delayMs @param {(ms: number) => unknown} sleepFn @returns {Promise<T | null>} */
async function pollUntil(fn, attempts, delayMs, sleepFn) {
  for (let i = 0; i < attempts; i += 1) {
    if (i > 0 && delayMs > 0) await sleepFn(delayMs);
    const res = await fn(i);
    if (res) return res;
  }
  return null;
}

/** @param {GeminiTab} tab @returns {Promise<unknown>} */
async function readTabUrl(tab) {
  try {
    return typeof tab.url === 'function' ? await tab.url() : typeof tab.playwright?.url === 'function' ? await tab.playwright.url() : tab.url;
  } catch { return null; }
}

/** @param {unknown} rawUrl @returns {string} */
export function classifyMismatchUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl) return 'url_mismatch';
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return 'url_mismatch';
    const host = parsed.hostname.toLowerCase();
    if (host === 'accounts.google.com') return 'sign_in_required';
    if (/^www\.google\.(?:[a-z]{2,}|(?:co|com)\.[a-z]{2})$/.test(host) && (parsed.pathname === '/sorry' || parsed.pathname.startsWith('/sorry/'))) {
      return 'challenge_required';
    }
  } catch {}
  return 'url_mismatch';
}

/** @param {GeminiTab} tab @param {unknown} threadUrl @returns {Promise<string | null>} */
async function checkUrl(tab, threadUrl) {
  const url = await readTabUrl(tab);
  return url === threadUrl ? null : classifyMismatchUrl(url);
}

/** @param {GeminiTab} tab @param {unknown} threadUrl @returns {Promise<boolean>} */
async function matchesUrl(tab, threadUrl) {
  return (await readTabUrl(tab)) === threadUrl;
}

/** @param {GeminiTab} tab */
async function readComposer(tab) {
  try {
    const ax = await tab.ax.get('state', { disableDiffing: true });
    if (typeof ax !== 'string' || !ax) return null;
    const line = ax.split(/\r?\n/).find((v) => COMPOSER_RE.test(v)) ?? null;
    const m = line?.match(/(?:^|\s)(\d+) text entry area/);
    if (!m || line === null) return { ax, line, idx: null };
    return { ax, line, idx: Number(m[1]) };
  } catch { return null; }
}

/** @param {unknown} ax @param {RegExp} expectedModelRe @returns {boolean} */
function hasAxPickerModel(ax, expectedModelRe) {
  if (typeof ax !== 'string' || !ax) return false;
  return ax.split(/\r?\n/).some((line) => {
    const m = line.match(AX_PICKER_LINE_RE);
    if (!m || AX_INACTIVE_RE.test(m[1] || '')) return false;
    const label = (m[2] ?? m[3] ?? '').trim();
    return expectedModelRe.test(label);
  });
}

/** @param {GeminiTab} tab @param {DispatchGemini.Role} role @param {string | RegExp | undefined} name @param {boolean} [activeOnly] @returns {Promise<boolean | null>} */
async function hasRoleElement(tab, role, name, activeOnly = false) {
  try {
    const opts = typeof name === 'string' ? { name, exact: true } : name !== undefined ? { name } : undefined;
    const loc = opts ? tab.playwright.getByRole(role, opts) : tab.playwright.getByRole(role);
    if (typeof loc?.count === 'function') {
      const count = await loc.count();
      if (!activeOnly) return count > 0;
      for (let i = 0; i < count; i++) {
        const item = loc.nth(i);
        const visible = await item.isVisible();
        const enabled = typeof item.isEnabled === 'function' ? await item.isEnabled() : true;
        if (visible && enabled) return true;
      }
      return false;
    }
    if (activeOnly) return null;
    if (typeof loc?.isVisible === 'function') return Boolean(await loc.isVisible());
  } catch {}
  return null;
}

/** @param {GeminiTab} tab @returns {Promise<string | null>} */
async function checkBlockingButtons(tab) {
  const signIn = await hasRoleElement(tab, 'button', SIGN_IN_BTN_RE, true);
  if (signIn === null) return 'permission_state_unavailable';
  if (signIn) return 'sign_in_required';
  const consent = await hasRoleElement(tab, 'button', CONSENT_BTN_RE, true);
  if (consent === null) return 'permission_state_unavailable';
  if (consent) return 'consent_required';
  // Avis de quota visible hors du fil : vérifié aux mêmes moments que les autres bloqueurs.
  if (await hasGlobalQuotaNotice(tab)) return 'quota_exceeded';
  return null;
}

/** @param {unknown} line @param {string} expectedBody @param {string} marker @returns {boolean} */
function composerHasBodyAndMarker(line, expectedBody, marker) {
  const m = typeof line === 'string' ? line.match(/\bValue:(.*)$/) : null;
  const val = normalizeWs(m ? m[1] : '');
  const normBody = normalizeWs(expectedBody);
  return Boolean(val && normBody && val.includes(marker) && val.includes(normBody));
}

/** @param {DispatchGemini.Locator | null | undefined} loc @param {number} timeoutMs @param {(ms: number) => unknown} sleepFn @returns {Promise<DispatchGemini.Locator | null>} */
async function waitVisible(loc, timeoutMs, sleepFn) {
  if (!loc) return null;
  const target = typeof loc.first === 'function' ? loc.first() : loc;
  if (typeof target?.waitFor === 'function') {
    try {
      await target.waitFor({ state: 'visible', timeout: timeoutMs });
      return target;
    } catch { return null; }
  }
  const attempts = Math.max(1, Math.ceil(timeoutMs / 150));
  return pollUntil(async () => {
    try {
      if (typeof loc.count === 'function') {
        const count = await loc.count();
        for (let i = 0; i < count; i++) {
          const item = loc.nth(i);
          if (await item.isVisible()) return item;
        }
        return null;
      }
      if (typeof target?.isVisible === 'function' && (await target.isVisible())) return target;
    } catch {}
    return null;
  }, attempts, 150, sleepFn);
}

/** @param {DispatchGemini.Locator | null | undefined} loc @returns {Promise<boolean>} */
async function isRadioChecked(loc) {
  if (typeof loc?.isChecked === 'function') {
    try { return Boolean(await loc.isChecked()); } catch {}
  }
  if (typeof loc?.getAttribute === 'function') {
    try { return (await loc.getAttribute('aria-checked')) === 'true'; } catch {}
  }
  return false;
}

/** @param {DispatchGemini.Locator | null | undefined} loc @returns {Promise<boolean>} */
async function isControlEnabled(loc) {
  try {
    if (typeof loc?.isEnabled === 'function' && !(await loc.isEnabled())) return false;
    if (typeof loc?.getAttribute === 'function' && (await loc.getAttribute('aria-disabled')) === 'true') return false;
    return true;
  } catch { return false; }
}

/** @param {GeminiTab} tab @param {(ms: number) => unknown} sleepFn @returns {Promise<string | null>} */
async function restoreNeonHighEffort(tab, sleepFn) {
  const pickerBtn = await waitVisible(tab.playwright.getByRole('button', { name: NEON_PICKER_BTN_RE }), 1500, sleepFn);
  if (!pickerBtn || !(await isControlEnabled(pickerBtn))) return 'wrong_model';
  try { await pickerBtn.click(); } catch { return 'neon_high_unavailable'; }

  const closePicker = async () => { try { await tab.ax.pressKey(null, 'Escape'); } catch {} };

  const neonRadio = await waitVisible(tab.playwright.getByRole('menuitemradio', { name: NEON_RADIO_RE }), RESTORE_WAIT_MS, sleepFn);
  if (!neonRadio || !(await isRadioChecked(neonRadio))) {
    await closePicker();
    return 'wrong_model';
  }

  const effortMenu = await waitVisible(tab.playwright.getByRole('menuitem', { name: EFFORT_MENU_RE }), RESTORE_WAIT_MS, sleepFn);
  if (!effortMenu || !(await isControlEnabled(effortMenu))) {
    await closePicker();
    return 'neon_high_unavailable';
  }
  try { await effortMenu.click(); } catch {
    await closePicker();
    return 'neon_high_unavailable';
  }

  const highRadio = await waitVisible(tab.playwright.getByRole('menuitemradio', { name: HIGH_EFFORT_RADIO_RE }), RESTORE_WAIT_MS, sleepFn);
  if (!highRadio || !(await isControlEnabled(highRadio))) {
    await closePicker();
    return 'neon_high_unavailable';
  }
  try { await highRadio.click(); } catch {
    await closePicker();
    return 'neon_high_unavailable';
  }

  const verified = await waitVisible(tab.playwright.getByRole('button', { name: MODEL_RE }), RESTORE_WAIT_MS, sleepFn);
  if (!verified) return 'neon_high_unverified';
  return null;
}

/** @param {string} snap @returns {string[]} */
function parseUserTurnLines(snap) {
  const lines = [];
  let inTurn = false;
  for (const line of snap.split(/\r?\n/)) {
    if (USER_HEADING_RE.test(line)) inTurn = true;
    else if (inTurn && TURN_EXIT_RE.test(line)) inTurn = false;
    if (inTurn) lines.push(line);
  }
  return lines;
}

/** @param {GeminiTab} tab @param {string} marker @returns {Promise<boolean>} */
async function hasUserTurnWithMarker(tab, marker) {
  const token = makeMarkerTokenRe(marker);
  if (typeof tab.playwright.domSnapshot === 'function') {
    try {
      const snap = await tab.playwright.domSnapshot();
      if (typeof snap === 'string') {
        return parseUserTurnLines(snap).some((line) => token.test(line));
      }
    } catch {}
  }
  try {
    const loc = tab.playwright.locator?.('user-query')?.filter?.({ hasText: token });
    return Boolean(loc && typeof loc.count === 'function' && (await loc.count()) > 0);
  } catch { return false; }
}

/** @param {GeminiTab} tab @returns {Promise<string[] | null>} */
async function readRecoveryUserTurns(tab) {
  if (typeof tab.playwright.domSnapshot === 'function') {
    try {
      const snap = await tab.playwright.domSnapshot();
      if (typeof snap !== 'string' || !snap.trim()) return null;
      return parseUserTurnLines(snap);
    } catch { return null; }
  }
  if (tab.playwright.domSnapshot !== undefined) return null;
  try {
    const loc = tab.playwright.locator?.('user-query');
    const texts = typeof loc?.allInnerTexts === 'function' ? await loc.allInnerTexts()
      : typeof loc?.allTextContents === 'function' ? await loc.allTextContents() : null;
    if (!Array.isArray(texts) || !texts.every((t) => typeof t === 'string' && Boolean(t.trim()))) return null;
    return texts;
  } catch { return null; }
}

/** @param {unknown} input @returns {Promise<DispatchGemini.SendResult>} */
export async function sendGeminiAssignment(input) {
  const cfg = /** @type {DispatchGemini.SendInput} */ (isRecord(input) ? input : {});
  const { tab, threadUrl, marker, message } = cfg;
  const browserId = cfg.browserId === undefined ? 'iab' : cfg.browserId;
  if (browserId !== 'iab' && browserId !== 'chrome') return outcome('not_sent', 'invalid_browser_id');

  const hasUrl = typeof tab?.url === 'function' || typeof tab?.url === 'string' || typeof tab?.playwright?.url === 'function';
  const hasModeInput = browserId === 'chrome' ? typeof tab?.ax?.typeText === 'function' : typeof tab?.ax?.paste === 'function';
  if (!tab?.ax?.get || !hasModeInput || !tab?.ax?.pressKey || !tab?.playwright?.getByRole || !hasUrl) {
    return outcome('not_sent', 'invalid_tab');
  }
  if (typeof threadUrl !== 'string' || !THREAD_URL_RE.test(threadUrl)) return outcome('not_sent', 'invalid_thread_url');
  const threadHash = hashGeminiThreadUrl(threadUrl);
  if (typeof marker !== 'string' || !marker.trim() || marker !== marker.trim()) return outcome('not_sent', 'invalid_marker');
  const cleaned = typeof message === 'string' ? message.replace(/^\s*@Agent Bridge Workstation[\s,:;-]*/i, '').trim() : '';
  if (!cleaned) return outcome('not_sent', 'invalid_message');

  const waitForIdleMs = cfg.waitForIdleMs === undefined ? 0 : cfg.waitForIdleMs;
  if (!isSafeInteger(waitForIdleMs) || waitForIdleMs < 0 || waitForIdleMs > MAX_IDLE_WAIT_MS) {
    return outcome('not_sent', 'invalid_wait_for_idle_ms');
  }
  const requestedModel = cfg.requestedModel === undefined ? 'neon_high' : cfg.requestedModel;
  if (requestedModel !== 'neon_high' && requestedModel !== 'hydrogen_high') {
    return outcome('not_sent', 'invalid_requested_model');
  }
  const restoreNeonHigh = cfg.restoreNeonHigh === undefined ? false : cfg.restoreNeonHigh;
  if (typeof restoreNeonHigh !== 'boolean' || (restoreNeonHigh && (browserId !== 'chrome' || requestedModel !== 'neon_high'))) {
    return outcome('not_sent', 'invalid_restore_neon_high');
  }
  const sleepFn = typeof cfg.sleep === 'function' ? cfg.sleep : defaultSleep;
  const nowFn = typeof cfg.now === 'function' ? cfg.now : () => Date.now();
  const body = cleaned.includes(marker) ? cleaned : `${marker}\n${cleaned}`;

  const urlErr = await checkUrl(tab, threadUrl);
  if (urlErr) return outcome('not_sent', urlErr);
  if (await hasUserTurnWithMarker(tab, marker)) return outcome('submitted', 'deduped', { deduped: true, threadHash });

  const idleDeadline = nowFn() + waitForIdleMs;
  /** @type {Awaited<ReturnType<typeof readComposer>>} */
  let initial = null;
  for (let attempt = 0; attempt < MAX_IDLE_ATTEMPTS; attempt += 1) {
    if (attempt > 0) {
      const loopUrlErr = await checkUrl(tab, threadUrl);
      if (loopUrlErr) return outcome('not_sent', loopUrlErr);
      if (await hasUserTurnWithMarker(tab, marker)) return outcome('submitted', 'deduped', { deduped: true, threadHash });
    }
    initial = await readComposer(tab);
    if (!initial) return outcome('not_sent', 'ax_unavailable');

    const blockErr = await checkBlockingButtons(tab);
    if (blockErr) return outcome('not_sent', blockErr);
    if (initial.idx !== null && !/Value:\s*$/.test(initial.line)) return outcome('not_sent', 'draft_present');

    const stopActive = await hasRoleElement(tab, 'button', STOP_BTN_RE, true);
    if (stopActive === null) return outcome('not_sent', 'stop_state_unavailable');

    const canWaitMore = waitForIdleMs > 0 && nowFn() < idleDeadline && attempt + 1 < MAX_IDLE_ATTEMPTS;
    if (stopActive) {
      if (canWaitMore) {
        await sleepFn(Math.min(IDLE_POLL_MS, Math.max(0, idleDeadline - nowFn())));
        continue;
      }
      return outcome('not_sent', 'response_in_progress');
    }
    if (initial.idx === null) {
      if (canWaitMore) {
        await sleepFn(Math.min(IDLE_POLL_MS, Math.max(0, idleDeadline - nowFn())));
        continue;
      }
      return outcome('not_sent', 'composer_missing');
    }
    break;
  }

  if (!initial) return outcome('not_sent', 'ax_unavailable');

  const expectedModelRe = requestedModel === 'hydrogen_high' ? HYDROGEN_HIGH_RE : MODEL_RE;
  let modelRestored = false;
  const modelOk = await hasRoleElement(tab, 'button', expectedModelRe, true);
  if (modelOk === false || (modelOk === null && !hasAxPickerModel(initial.ax, expectedModelRe))) {
    if (!restoreNeonHigh || requestedModel !== 'neon_high') return outcome('not_sent', 'wrong_model');
    const restoreErr = await restoreNeonHighEffort(tab, sleepFn);
    if (restoreErr) return outcome('not_sent', restoreErr);
    const restoreUrlErr = await checkUrl(tab, threadUrl);
    if (restoreUrlErr) return outcome('not_sent', restoreUrlErr);
    const blockAfter = await checkBlockingButtons(tab);
    if (blockAfter) return outcome('not_sent', blockAfter);
    const stopAfter = await hasRoleElement(tab, 'button', STOP_BTN_RE, true);
    if (stopAfter === null) return outcome('not_sent', 'stop_state_unavailable');
    if (stopAfter) return outcome('not_sent', 'response_in_progress');
    initial = await readComposer(tab);
    if (!initial) return outcome('not_sent', 'ax_unavailable');
    if (initial.idx === null) return outcome('not_sent', 'composer_missing');
    if (!/Value:\s*$/.test(initial.line)) return outcome('not_sent', 'draft_present');
    modelRestored = true;
  }

  /** @param {string | RegExp | undefined} name */
  const waitMenu = (name) => pollUntil(async () => {
    const active = await hasRoleElement(tab, 'menuitem', name, true);
    return active === true || (active === null && (await hasRoleElement(tab, 'menuitem', name, false)) === true);
  }, MENU_POLL_ATTEMPTS, MENU_POLL_MS, sleepFn);

  const checkPreEnter = async () => (await checkUrl(tab, threadUrl)) || (await checkBlockingButtons(tab));

  if (browserId === 'chrome') {
    const chromeAx = /** @type {DispatchGemini.ChromeAccessibility} */ (tab.ax);
    try { await chromeAx.typeText(initial.idx, '@'); } catch { return outcome('not_sent', 'mention_trigger_failed'); }
    if (!(await waitMenu(undefined))) return outcome('not_sent', 'connector_menu_missing');

    const preFilterErr = await checkPreEnter();
    if (preFilterErr) return outcome('not_sent', preFilterErr);
    try { await chromeAx.typeText(null, 'Agent Bridge'); } catch { return outcome('not_sent', 'connector_filter_failed'); }
    if (!(await waitMenu(CONNECTOR))) return outcome('not_sent', 'connector_menu_missing');

    const preSelectErr = await checkPreEnter();
    if (preSelectErr) return outcome('not_sent', preSelectErr);
    try { await tab.ax.pressKey(null, 'Enter'); } catch { return outcome('not_sent', 'connector_select_failed'); }

    const chipRes = await pollUntil(async () => {
      const chipUrlErr = await checkUrl(tab, threadUrl);
      if (chipUrlErr) return { err: chipUrlErr };
      const chip = await readComposer(tab);
      return chip && chip.idx !== null && CHIP_VALUE_RE.test(chip.line) ? { ok: true } : null;
    }, 6, 250, sleepFn);
    if (!chipRes) return outcome('not_sent', 'connector_not_selected');
    if (chipRes.err) return outcome('not_sent', chipRes.err);

    const singleLineBody = body.replace(/\r?\n+/g, ' ').replace(/\s+/g, ' ').trim();
    const preBodyErr = await checkPreEnter();
    if (preBodyErr) return outcome('not_sent', preBodyErr);
    try { await chromeAx.typeText(null, requestedModel === 'neon_high' ? ` ${singleLineBody}` : singleLineBody); } catch { return outcome('not_sent', 'type_failed'); }

    let missingBodyReason = 'connector_not_selected';
    const bodyRes = await pollUntil(async () => {
      const bodyUrlErr = await checkUrl(tab, threadUrl);
      if (bodyUrlErr) return { err: bodyUrlErr };
      const ready = await readComposer(tab);
      if (!ready || ready.idx === null || !CHIP_VALUE_RE.test(ready.line)) {
        missingBodyReason = 'connector_not_selected';
        return null;
      }
      missingBodyReason = 'message_not_verified';
      return composerHasBodyAndMarker(ready.line, singleLineBody, marker) ? { ok: true } : null;
    }, 4, 150, sleepFn);
    if (bodyRes && 'err' in bodyRes && bodyRes.err) return outcome('not_sent', bodyRes.err);
    if (!bodyRes) return outcome('not_sent', missingBodyReason);

    const stopBeforeEnter = await hasRoleElement(tab, 'button', STOP_BTN_RE, true);
    if (stopBeforeEnter === true) return outcome('not_sent', 'response_in_progress');
    if (stopBeforeEnter === null) return outcome('not_sent', 'stop_state_unavailable');

    const preEnterErr = await checkPreEnter();
    if (preEnterErr) return outcome('not_sent', preEnterErr);

    try { await tab.ax.pressKey(null, 'Enter'); } catch { return outcome('uncertain', 'enter_failed'); }
  } else {
    const iabAx = /** @type {DispatchGemini.IabAccessibility} */ (tab.ax);
    try { await iabAx.paste(initial.idx, '@'); } catch { return outcome('not_sent', 'mention_trigger_failed'); }
    try { await tab.playwright.getByRole('menuitem', { name: CONNECTOR, exact: true }).click(); } catch { return outcome('not_sent', 'connector_menu_missing'); }

    const iabChipUrlErr = await checkUrl(tab, threadUrl);
    if (iabChipUrlErr) return outcome('not_sent', iabChipUrlErr);
    const chip = await readComposer(tab);
    if (!chip || chip.idx === null || !CHIP_VALUE_RE.test(chip.line)) return outcome('not_sent', 'connector_not_selected');

    try { await iabAx.paste(chip.idx, body); } catch { return outcome('not_sent', 'paste_failed'); }

    const iabReadyUrlErr = await checkUrl(tab, threadUrl);
    if (iabReadyUrlErr) return outcome('not_sent', iabReadyUrlErr);
    const ready = await readComposer(tab);
    if (!ready || ready.idx === null || !CHIP_VALUE_RE.test(ready.line)) return outcome('not_sent', 'connector_not_selected');

    const preEnterErr = await checkPreEnter();
    if (preEnterErr) return outcome('not_sent', preEnterErr);

    try { await tab.ax.pressKey(ready.idx, 'Enter'); } catch { return outcome('uncertain', 'enter_failed'); }
  }

  const sentRes = await pollUntil(async () => {
    const postUrlErr = await checkUrl(tab, threadUrl);
    if (postUrlErr) return { err: postUrlErr === 'url_mismatch' ? 'url_changed_after_enter' : postUrlErr };
    return (await hasUserTurnWithMarker(tab, marker)) ? { ok: true } : null;
  }, POST_ENTER_ATTEMPTS, POST_ENTER_POLL_MS, sleepFn);
  if (sentRes?.err) return outcome('uncertain', sentRes.err);
  if (sentRes) return outcome('submitted', 'sent', { deduped: false, threadHash, ...(modelRestored ? { modelRestored: true } : {}) });
  // Tour non confirmé après Entrée : un avis de quota global apparu entre-temps explique l'échec.
  if (await hasGlobalQuotaNotice(tab)) return outcome('uncertain', 'quota_exceeded');
  return outcome('uncertain', 'unconfirmed_after_enter');
}

/** @param {unknown} input @returns {Promise<DispatchGemini.ModelEvidence>} */
export async function observeGeminiModelEvidence(input) {
  const cfg = /** @type {DispatchGemini.ObserveInput} */ (isRecord(input) ? input : {});
  const { tab, threadUrl, marker } = cfg;
  const hasUrl = typeof tab?.url === 'function' || typeof tab?.url === 'string' || typeof tab?.playwright?.url === 'function';
  if (!tab?.playwright?.getByRole || !hasUrl) return unknownModelEvidence();
  if (typeof threadUrl !== 'string' || !THREAD_URL_RE.test(threadUrl)) return unknownModelEvidence();
  if (typeof marker !== 'string' || !marker.trim() || marker !== marker.trim()) return unknownModelEvidence();
  if (!(await matchesUrl(tab, threadUrl))) return unknownModelEvidence();

  try {
    const containers = tab.playwright.locator?.('.conversation-container');
    const total = containers && typeof containers.count === 'function' ? await containers.count() : 0;
    if (!Number.isSafeInteger(total) || total < 1 || !containers) return unknownModelEvidence();

    const token = makeMarkerTokenRe(marker);
    const matches = [];
    for (let i = 0; i < total; i += 1) {
      const turn = containers.nth(i);
      const uq = turn?.locator?.(':scope > user-query');
      if (!uq || typeof uq.count !== 'function' || (await uq.count()) !== 1) continue;
      const uqEl = typeof uq.first === 'function' ? uq.first() : uq;
      const uqText = typeof uqEl.innerText === 'function' ? await uqEl.innerText() : await uqEl.textContent?.();
      if (token.test(String(uqText || ''))) matches.push(i);
    }
    if (matches.length !== 1) return unknownModelEvidence();

    const idx = matches[0];
    const turn = containers.nth(idx);
    // Avis de quota : seulement la réponse visible de ce tour unique, indépendamment des bandeaux.
    const quotaNotice = await readTurnQuotaNotice(turn);
    const disclaimers = turn?.locator?.(':scope > model-response-disclaimers');
    const dCount = disclaimers && typeof disclaimers.count === 'function' ? await disclaimers.count() : 0;
    if (!Number.isSafeInteger(dCount) || dCount < 1 || !disclaimers) return { ...unknownModelEvidence(), quotaNotice };

    let substituted = false;
    let demandNotice = false;
    for (let j = 0; j < dCount; j += 1) {
      const el = disclaimers.nth(j);
      if (typeof el.isVisible === 'function' && !(await el.isVisible())) continue;
      const raw = typeof el.innerText === 'function' ? await el.innerText() : await el.textContent?.();
      const txt = normalizeWs(raw).replace(/\u2019/g, "'");
      if (DIFF_MODEL_BANNER_RE.test(txt)) substituted = true;
      if (DEMAND_BANNER_RE.test(txt)) demandNotice = true;
    }

    const isLastTurn = idx === total - 1;
    const subsequentSelector = isLastTurn ? await observePickerMode(tab) : 'unknown';
    return {
      substitution: substituted ? 'explicit_fallback_banner' : 'unknown',
      demandNotice,
      subsequentSelector,
      turnMatched: true,
      isLastTurn,
      quotaNotice,
    };
  } catch {
    return unknownModelEvidence();
  }
}

/** @param {unknown} input @returns {Promise<DispatchGemini.RecoveryResult>} */
export async function verifyGeminiRecoveryThread(input) {
  const cfg = /** @type {DispatchGemini.RecoveryInput} */ (isRecord(input) ? input : {});
  const { tab, threadUrl, startMarker, workMarker, expectedThreadHash } = cfg;
  const threadHash = hashGeminiThreadUrl(threadUrl);
  /** @param {unknown} value @returns {value is string} */
  const validMarker = (value) => typeof value === 'string' && Boolean(value.trim()) && value === value.trim();
  if (!tab?.playwright || !threadHash || !validMarker(startMarker) || (workMarker !== undefined && (!validMarker(workMarker) || workMarker === startMarker))) {
    return { ok: false, reasonCode: 'invalid_input' };
  }
  if (typeof expectedThreadHash !== 'string' || !/^[0-9a-f]{64}$/.test(expectedThreadHash) || threadHash !== expectedThreadHash) {
    return { ok: false, reasonCode: 'thread_mismatch' };
  }
  const recUrlErr = await checkUrl(tab, threadUrl);
  if (recUrlErr) return { ok: false, reasonCode: recUrlErr };
  const userTurns = await readRecoveryUserTurns(tab);
  if (!userTurns) return { ok: false, reasonCode: 'user_turns_unavailable' };
  const workToken = workMarker ? makeMarkerTokenRe(workMarker) : null;
  if (workToken && userTurns.some((line) => workToken.test(line))) {
    return { ok: false, reasonCode: 'work_already_in_thread' };
  }
  const startToken = makeMarkerTokenRe(startMarker);
  if (!userTurns.some((line) => startToken.test(line))) {
    return { ok: false, reasonCode: 'start_marker_missing' };
  }
  const uiModelEvidence = await observeGeminiModelEvidence({ tab, threadUrl, marker: startMarker });
  return { ok: true, reasonCode: 'verified', threadHash, uiModelEvidence };
}
