// Per-user violation history of escalating aliases: { "guild:user:alias": [ISO time | { at, keep: true }] }.
// A violation punished with a kick or ban locks in the ones still counting ({ keep }): they never expire, so a
// kicked user who rejoins continues from there (e.g. "warn; kick; ban; expires 30m": 2 in 30m = kick, then ban).
import { readFileSync, writeFileSync } from 'node:fs';

export const VIOLATION_FILE = process.env.ONYX_VIOLATION_FILE ?? new URL('./violations.json', import.meta.url);
const load = () => { try { return JSON.parse(readFileSync(VIOLATION_FILE, 'utf8')); } catch { return {}; } };
const save = (v) => writeFileSync(VIOLATION_FILE, JSON.stringify(v, null, 2));
const atOf = (e) => (typeof e === 'string' ? e : e.at);
const counts = (e, since) => typeof e !== 'string' || Date.parse(e) >= since;

/** Violations of `key` still counting (kept, or younger than `expiresMs`; null = never expire). */
export function countViolations(key, expiresMs) {
  const since = expiresMs ? Date.now() - expiresMs : 0;
  return (load()[key] ?? []).filter((e) => counts(e, since)).length;
}

/** Store a violation, dropping expired ones of the same key; `keep` (a kick/ban) locks in the ones still counting. */
export function addViolation(key, at, expiresMs, keep = false) {
  const v = load(), since = expiresMs ? Date.now() - expiresMs : 0;
  const live = [...(v[key] ?? []).filter((e) => counts(e, since)), at];
  v[key] = (keep ? live.map((e) => ({ at: atOf(e), keep: true })) : live).slice(-100);
  save(v);
}

/** Undo: forget one violation. */
export function removeViolation({ key, at }) {
  const v = load();
  const i = (v[key] ?? []).findIndex((e) => atOf(e) === at);
  if (i >= 0) v[key].splice(i, 1); // just one: two violations can share a timestamp
  if (!v[key]?.length) delete v[key];
  save(v);
}
