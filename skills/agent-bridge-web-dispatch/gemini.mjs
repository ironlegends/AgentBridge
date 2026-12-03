// SPDX-License-Identifier: Apache-2.0
// Dedicated internal-browser Gemini Web assignment sender (no Chrome, navigation, or model switch).

const CONNECTOR = 'Agent Bridge Workstation';
const THREAD_URL_RE = /^https:\/\/gemini\.google\.com\/app\/[A-Za-z0-9_-]+$/;
const MODEL_RE = /(?:actuellement\s+Neon\s+Élevé|currently\s+Neon\s+High)/i;
const COMPOSER_RE = /text entry area \(settable\) Description: (?:Saisissez un prompt pour Gemini|Enter a prompt for Gemini|Enter a prompt here|Ask Gemini)\b/;
const CHIP_VALUE_RE = /Value:.*Agent Bridge Workstation/;
const USER_HEADING_RE = /^\s*(?:-\s+)?heading\b.*(?:Vous avez dit|You said)/i;
const TURN_EXIT_RE = /^\s*(?:-\s+)?(?:heading\b|textbox\b|text entry area\b|navigation\b|contentinfo\b|complementary\b)/i;
const BLOCKING_BTN_RE = /^(?:se connecter|sign in|toujours autoriser|always allow|autoriser une fois|allow once|autoriser cet outil|allow this tool)$/i;
const POST_ENTER_ATTEMPTS = 6;
const POST_ENTER_POLL_MS = 300;

const outcome = (status, reasonCode, extra = {}) => ({
  status, ok: status === 'submitted', uncertain: status === 'uncertain',
  sendBoundaryCrossed: status === 'uncertain' || (status === 'submitted' && !extra.deduped),
  reasonCode, ...extra,
});

async function matchesUrl(tab, threadUrl) {
  try {
    const url = typeof tab.url === 'function' ? await tab.url() : typeof tab.playwright?.url === 'function' ? await tab.playwright.url() : tab.url;
    return url === threadUrl;
  } catch { return false; }
}

async function readComposer(tab) {
  try {
    const ax = await tab.ax.get('state', { disableDiffing: true });
    if (typeof ax !== 'string' || !ax) return null;
    const line = ax.split(/\r?\n/).find((v) => COMPOSER_RE.test(v)) ?? null;
    const m = line?.match(/(?:^|\s)(\d+) text entry area/);
    return { ax, line, idx: m ? Number(m[1]) : null };
  } catch { return null; }
}

async function hasRoleButton(tab, name, activeOnly = false) {
  try {
    const btn = tab.playwright.getByRole('button', { name });
    if (typeof btn?.count === 'function') {
      const count = await btn.count();
      if (!activeOnly) return count > 0;
      for (let i = 0; i < count; i++) {
        const item = btn.nth(i);
        if (await item.isVisible() && await item.isEnabled()) return true;
      }
      return false;
    }
    if (activeOnly) return null;
    if (typeof btn?.isVisible === 'function') return Boolean(await btn.isVisible());
  } catch {}
  return null;
}

async function hasUserTurnWithMarker(tab, marker) {
  const escaped = marker.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const token = new RegExp(`(?:^|[^A-Za-z0-9_:-])${escaped}(?=$|[^A-Za-z0-9_:-])`);
  if (typeof tab.playwright.domSnapshot === 'function') {
    try {
      const snap = await tab.playwright.domSnapshot();
      if (typeof snap === 'string') {
        let inTurn = false;
        for (const line of snap.split(/\r?\n/)) {
          if (USER_HEADING_RE.test(line)) inTurn = true;
          else if (inTurn && TURN_EXIT_RE.test(line)) inTurn = false;
          if (inTurn && token.test(line)) return true;
        }
        return false;
      }
    } catch {}
  }
  try {
    const loc = tab.playwright.locator?.('user-query')?.filter?.({ hasText: token });
    return Boolean(loc && typeof loc.count === 'function' && (await loc.count()) > 0);
  } catch { return false; }
}

export async function sendGeminiAssignment(input) {
  const { tab, threadUrl, marker, message } = input && typeof input === 'object' ? input : {};
  const hasUrl = typeof tab?.url === 'function' || typeof tab?.url === 'string' || typeof tab?.playwright?.url === 'function';
  if (!tab?.ax?.get || !tab?.ax?.paste || !tab?.ax?.pressKey || !tab?.playwright?.getByRole || !hasUrl) return outcome('not_sent', 'invalid_tab');
  if (typeof threadUrl !== 'string' || !THREAD_URL_RE.test(threadUrl)) return outcome('not_sent', 'invalid_thread_url');
  if (typeof marker !== 'string' || !marker.trim() || marker !== marker.trim()) return outcome('not_sent', 'invalid_marker');
  const cleaned = typeof message === 'string' ? message.replace(/^\s*@Agent Bridge Workstation[\s,:;-]*/i, '').trim() : '';
  if (!cleaned) return outcome('not_sent', 'invalid_message');
  const body = cleaned.includes(marker) ? cleaned : `${marker}\n${cleaned}`;

  if (!(await matchesUrl(tab, threadUrl))) return outcome('not_sent', 'url_mismatch');
  if (await hasUserTurnWithMarker(tab, marker)) return outcome('submitted', 'deduped', { deduped: true });

  const initial = await readComposer(tab);
  if (!initial) return outcome('not_sent', 'ax_unavailable');
  const permission = await hasRoleButton(tab, BLOCKING_BTN_RE, true);
  if (permission === null) return outcome('not_sent', 'permission_state_unavailable');
  if (permission) return outcome('not_sent', 'permission_required');
  if (initial.idx === null) return outcome('not_sent', 'composer_missing');
  if (!/Value:\s*$/.test(initial.line)) return outcome('not_sent', 'draft_present');
  const modelOk = await hasRoleButton(tab, MODEL_RE);
  if (modelOk === false || (modelOk === null && !MODEL_RE.test(initial.ax))) return outcome('not_sent', 'wrong_model');

  try { await tab.ax.paste(initial.idx, '@'); } catch { return outcome('not_sent', 'mention_trigger_failed'); }
  try { await tab.playwright.getByRole('menuitem', { name: CONNECTOR, exact: true }).click(); } catch { return outcome('not_sent', 'connector_menu_missing'); }

  if (!(await matchesUrl(tab, threadUrl))) return outcome('not_sent', 'url_mismatch');
  const chip = await readComposer(tab);
  if (!chip || chip.idx === null || !CHIP_VALUE_RE.test(chip.line)) return outcome('not_sent', 'connector_not_selected');

  try { await tab.ax.paste(chip.idx, body); } catch { return outcome('not_sent', 'paste_failed'); }

  if (!(await matchesUrl(tab, threadUrl))) return outcome('not_sent', 'url_mismatch');
  const ready = await readComposer(tab);
  if (!ready || ready.idx === null || !CHIP_VALUE_RE.test(ready.line)) return outcome('not_sent', 'connector_not_selected');

  try { await tab.ax.pressKey(ready.idx, 'Enter'); } catch { return outcome('uncertain', 'enter_failed'); }

  for (let i = 0; i < POST_ENTER_ATTEMPTS; i += 1) {
    if (i > 0) await new Promise((r) => setTimeout(r, POST_ENTER_POLL_MS));
    if (!(await matchesUrl(tab, threadUrl))) return outcome('uncertain', 'url_changed_after_enter');
    if (await hasUserTurnWithMarker(tab, marker)) return outcome('submitted', 'sent', { deduped: false });
  }
  return outcome('uncertain', 'unconfirmed_after_enter');
}
