// Fluxer OAuth2 login for the web UI: authorization code grant with PKCE, scope identify only (we just need who it is).
// Sessions are HMAC-signed cookies, so nothing is stored server-side; who may log in is checked on every request.
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export const API = 'https://api.fluxer.app/v1';
export const SESSION_MS = 7 * 864e5;
const STATE_MS = 10 * 60e3; // Fluxer's codes last 10 minutes too

const mac = (secret, s) => createHmac('sha256', secret).update(s).digest('base64url');
const same = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && timingSafeEqual(x, y); };

/** `data` (with an `exp` time) as "payload.signature". */
export const seal = (secret, data) => { const p = Buffer.from(JSON.stringify(data)).toString('base64url'); return `${p}.${mac(secret, p)}`; };
/** The data of a sealed token, or null if it was tampered with, is malformed or expired. */
export function unseal(secret, token, now = Date.now()) {
  const parts = String(token ?? '').split('.');
  if (parts.length !== 2 || !same(parts[1], mac(secret, parts[0]))) return null;
  try { const d = JSON.parse(Buffer.from(parts[0], 'base64url')); return d && d.exp > now ? d : null; } catch { return null; }
}

/** The request's cookies; a malformed one is skipped. */
export function cookies(req) {
  const out = {};
  for (const c of String(req.headers.cookie ?? '').split(/;\s*/)) {
    const i = c.indexOf('=');
    if (i > 0) try { out[c.slice(0, i)] = decodeURIComponent(c.slice(i + 1)); } catch { /* skip */ }
  }
  return out;
}
export const setCookie = (name, value, maxAgeMs, secure) => `${name}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${Math.floor(maxAgeMs / 1000)}${secure ? '; Secure' : ''}`;

/** Step 1: where to send the browser, and the cookie that remembers this attempt (state + PKCE verifier). */
export function startLogin(secret, { clientId, redirectUri }, now = Date.now()) {
  const state = randomBytes(16).toString('base64url'), verifier = randomBytes(32).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  const q = new URLSearchParams({ response_type: 'code', client_id: clientId, redirect_uri: redirectUri, scope: 'identify', state, code_challenge: challenge, code_challenge_method: 'S256' });
  return { url: `${API}/oauth2/authorize?${q}`, pending: seal(secret, { state, verifier, exp: now + STATE_MS }) };
}

/**
 * Step 2, the callback: check it belongs to the attempt in `pending`, swap the code for a token, read the user, then
 * revoke the token (we never use it again). Returns { id, name }; throws an Error with a message for people.
 */
export async function finishLogin(secret, pending, query, { clientId, clientSecret, redirectUri }, fetchImpl = fetch) {
  const p = unseal(secret, pending), state = query.get('state');
  if (!p || !state || !same(state, p.state)) throw new Error('This login attempt expired or was started somewhere else. Try again.');
  if (query.get('error')) throw new Error(`Fluxer did not log you in (${query.get('error')}).`);
  const creds = { client_id: clientId, client_secret: clientSecret };
  const form = (o) => ({ method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ ...o, ...creds }) });
  const res = await fetchImpl(`${API}/oauth2/token`, form({ grant_type: 'authorization_code', code: query.get('code') ?? '', redirect_uri: redirectUri, code_verifier: p.verifier }));
  const tok = await res.json().catch(() => ({}));
  if (!res.ok || !tok.access_token) throw new Error(`Fluxer refused the login (${tok.error ?? `HTTP ${res.status}`}). If it says invalid_client, the client secret under Settings › General is wrong.`);
  try {
    const u = await fetchImpl(`${API}/oauth2/userinfo`, { headers: { Authorization: `Bearer ${tok.access_token}` } }).then((r) => r.json());
    if (!/^\d{15,}$/.test(String(u?.id))) throw new Error("Fluxer didn't say who you are. Try again.");
    return { id: String(u.id), name: String((u.discriminator && u.discriminator !== '0' ? `${u.username}#${u.discriminator}` : u.username) ?? u.id) };
  } finally {
    fetchImpl(`${API}/oauth2/token/revoke`, form({ token: tok.access_token, token_type_hint: 'access_token' })).catch(() => {});
  }
}

/** User IDs in any text ("1, 2\n3"). */
export const userIds = (text) => [...new Set(String(text ?? '').match(/\d{15,}/g) ?? [])];
