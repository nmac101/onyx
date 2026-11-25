// One gate in front of every Fluxer API request the bot makes. Fluxer's 429 body is plain text ("rate limited"), so the
// library never learns a limit is IP-wide and only pauses that one route: everything else kept hitting Fluxer, and each
// extra 429 can stretch the ban. Here a 429 anywhere pauses all requests for its Retry-After, and requests start
// at most one per GAP_MS so bursts (kicks with purges, scans, name lookups) can't trip the limit in the first place.

export const GAP_MS = Number(process.env.ONYX_REST_GAP_MS ?? 200); // 5 requests a second at most
const MAX_TRIES = 3;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Shared state, shown on the dashboard: pausedUntil (ms) and the last 429. */
export const limit = { pausedUntil: 0, last429: null, waiting: 0 };

let turn = Promise.resolve(), lastStart = 0;
/** Wait for this request's turn: after any pause, and GAP_MS after the previous request started. */
function myTurn() {
  const t = turn.then(async () => {
    for (let wait; (wait = Math.max(limit.pausedUntil, lastStart + GAP_MS) - Date.now()) > 0;) await sleep(wait);
    lastStart = Date.now();
  });
  turn = t.catch(() => {});
  return t;
}

/** Route `rest` (a @fluxerjs/rest REST, created with retries: 0) through the gate; it retries 429s itself. */
export function gate(rest) {
  const rm = rest.requestManager, request = rm.request.bind(rm);
  rm.request = async (method, route, options) => {
    for (let attempt = 1; ; attempt++) {
      limit.waiting++;
      try { await myTurn(); } finally { limit.waiting--; }
      try {
        return await request(method, route, options);
      } catch (e) {
        const is429 = e?.statusCode === 429 || e?.name === 'RateLimitError';
        if (is429) {
          const ms = Math.max(1000, (Number(e.retryAfter) || 5) * 1000);
          if (Date.now() + ms > limit.pausedUntil) console.warn(`Fluxer rate limit on ${method} ${route}: pausing all requests for ${Math.round(ms / 1000)}s`);
          limit.pausedUntil = Math.max(limit.pausedUntil, Date.now() + ms);
          limit.last429 = new Date().toISOString();
        }
        // Other failures: retry only reads that may succeed later; never repeat a POST/PATCH that might have gone through.
        const retry = is429 || (method === 'GET' && (e?.isRetryable || !e?.statusCode));
        if (!retry || (!is429 && attempt >= MAX_TRIES)) throw e; // a 429 is always waited out: giving up would e.g. leave the bot logged out for good
        if (!is429) await sleep(1000 * 2 ** attempt);
      }
    }
  };
  return rest;
}
