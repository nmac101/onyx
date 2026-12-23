// Malicious GitHub repos: when a community turns it on (Settings › Moderation), the executables and script files in every
// GitHub repo a member links (its default branch and its latest release's downloads) are checked with ClamAV and YARA on
// this machine, then (if those find nothing) on VirusTotal: looked up by SHA-256, and uploaded if VirusTotal has never seen them. "malicious" (MALICIOUS_AT+ engines flag a file): message
// deleted and the author punished (by default timed out for 24 hours); "dangerous" (2+ engines flag a file; a single one is a false positive): message kept,
// with a public warning (and punished, if a script is set). Staff are alerted either way and can go further. Staff are never checked.
import { PermissionFlags } from '@fluxerjs/core';
import { createHash, randomBytes } from 'node:crypto';
import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { lookup } from 'node:dns/promises';
import { mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import { connect } from 'node:net';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import { inflateRawSync } from 'node:zlib';
import { readJson, writeJson } from './store.js';
import { banOptions, logAction, nickFrom, parseActionAliases, parseDuration, resolveAlias, warnMember } from './bot.js';
import { namesOf } from './notify.js';
import { addViolation } from './violations.js';

// A repo's verdict is reused for CACHE_MS as is, then up to KEEP_MS while its latest push and release stay the same
// (checked on GitHub at most once per CACHE_MS). A file's VirusTotal result is reused for KEEP_MS, in any repo.
const CACHE_MS = 24 * 3600e3, KEEP_MS = 7 * 24 * 3600e3, MAX_QUEUE = 20, MAX_PER_MESSAGE = 3;
// Punishment actions (Settings › Moderation, the Actions syntax): unset = these; empty = none.
export const PUNISH_DEFAULT = { malicious: 'timeout 24h Malicious GitHub repo', dangerous: '' };
const PUNISH_KEY = { malicious: 'repoScanMalicious', dangerous: 'repoScanDangerous' };
/** The script for `level` as an alias line (counted per user and level), or null for no punishment. */
export const punishScript = (opts, level) => {
  const s = (opts[PUNISH_KEY[level]] ?? PUNISH_DEFAULT[level]).trim();
  return s ? `@repo-${level} = ${s}` : null;
};
/** A punishment's actions: the error text, or null if it's fine (empty is fine: no punishment). */
export const badPunishScript = (s) => (s?.trim() && (s.length > 500 || parseActionAliases(`x = ${s.trim()}`).errors.length) ? 'Write actions such as "timeout 24h Malicious GitHub repo" or "warn Dangerous GitHub repo; kick; ban", or leave it empty for no punishment.' : null);
export const MALICIOUS_AT = 5; // engines: a single engine or two often flags real tools (cheats, mod loaders, packers)
const MAX_FILES = 100; // per scan: ClamAV/YARA check them all; only flagged ones cost VirusTotal requests (the quota cuts a scan short)
const MAX_BYTES = 100e6, DIRECT_UPLOAD = 32e6, MAX_CLONE = 500e6; // MAX_CLONE: a Git/Radicle repo's clone, .git included // VirusTotal: up to 32 MB uploads directly, bigger needs an upload URL
// Checked first to last: executables, Windows scripts, then other scripts (common in normal repos, so they come last).
const KINDS = [/\.(exe|msi|scr)$/i, /\.(bat|cmd|ps1|psm1|vbs|vbe|wsf|hta|jse)$/i, /\.(js|mjs|cjs|sh|py)$/i];
const kind = (name) => KINDS.findIndex((re) => re.test(name));

// github.com/<owner>/<repo>; owners that are GitHub's own pages aren't repos.
const NOT_OWNERS = new Set(['orgs', 'topics', 'sponsors', 'settings', 'marketplace', 'features', 'login', 'about', 'explore', 'collections', 'trending', 'search', 'apps', 'notifications', 'pricing', 'enterprise', 'readme', 'site', 'security', 'customer-stories', 'events', 'team', 'join', 'users']);
/** The GitHub repos linked in `text`: ["owner/repo"], lower-case, unique, up to `max`. */
export function repoLinks(text, max = MAX_PER_MESSAGE) {
  const out = new Set();
  for (const [, owner, repo] of String(text ?? '').matchAll(/(?<![\w.-])(?:https?:\/\/)?(?:www\.)?github\.com\/([\w-]{1,39})\/([\w.-]{1,100})/giu)) {
    if (!NOT_OWNERS.has(owner.toLowerCase())) out.add(`${owner}/${repo.replace(/\.git$/i, '').replace(/[.,!?)]+$/, '')}`.toLowerCase());
  }
  return [...out].slice(0, max);
}

// Results and the VirusTotal quota used, kept across restarts: { repo: { at, level, files, skipped }, _quota }. Only the verdict: none of the repo's files.
export const SCAN_FILE = process.env.ONYX_REPOSCAN_FILE ?? new URL('./reposcan.json', import.meta.url);
const saved = readJson(SCAN_FILE);
// Flags without engine names (scanned before they were recorded) can't honour repoScanIgnore: dropped, so they're scanned again.
const unnamed = (f) => (f.malicious || f.suspicious || f.stats?.malicious || f.stats?.suspicious) && !f.engines;
export const cache = new Map(Object.entries(saved).filter(([, v]) => Array.isArray(v?.files) && !v.files.some(unnamed))); // older (scanrepo) verdicts are dropped
export const fileCache = new Map(Object.entries(saved._files ?? {}).filter(([, v]) => !unnamed(v))); // sha256 -> { at, stats, engines }: finished analyses only
export const whitelist = saved._whitelist ?? {}; // guildId -> ["owner/repo" or sha256]: %mal whitelist; repos are skipped by the repo scan, files count as clean
export const blacklist = saved._blacklist ?? {}; // the same for %mal blacklist: messages with them are deleted, nobody is punished
const save = () => writeJson(SCAN_FILE, { ...Object.fromEntries(cache), _quota: vtQuota, _files: Object.fromEntries(fileCache), _whitelist: whitelist, _blacklist: blacklist });

// VirusTotal's free API, per key: 4 requests a minute, 500 a day, 15.5K a month; every call (lookup, upload, poll) counts.
// Several keys (the setting holds them separated by spaces, commas or new lines) each get their own limits, so they add up.
// Days and months are counted in UTC. shortcut: assumes VirusTotal resets at UTC midnight / the 1st; a 429 from them still just fails the scan.
export const VT_DAY = 500, VT_MONTH = 15500;
export const parseKeys = (s) => [...new Set(String(s ?? '').split(/[\s,]+/).filter(Boolean))];
// Use per key, by a hash of it (the keys themselves stay in config.json only): { keyHash: { day, dayUsed, month, monthUsed } }.
let legacy = saved._quota && 'dayUsed' in saved._quota ? saved._quota : null; // from when there was one key: it goes to the first key used
export const vtQuota = legacy ? {} : { ...saved._quota };
const keyId = (k) => createHash('sha256').update(k).digest('hex').slice(0, 16);
/** VirusTotal requests left today (and this month) for `key`. */
export function vtLeft(key) {
  const q = (vtQuota[keyId(key)] ??= { day: '', dayUsed: 0, month: '', monthUsed: 0, ...legacy });
  legacy = null;
  const now = new Date().toISOString();
  if (q.day !== now.slice(0, 10)) Object.assign(q, { day: now.slice(0, 10), dayUsed: 0 });
  if (q.month !== now.slice(0, 7)) Object.assign(q, { month: now.slice(0, 7), monthUsed: 0 });
  return Math.min(VT_DAY - q.dayUsed, VT_MONTH - q.monthUsed);
}
/** `key`'s use record (for tests and the web UI). */
export const quota = (key) => (vtLeft(key), vtQuota[keyId(key)]);
const nextVt = new Map(); // key -> when its next request may go
/** The key to use for work needing `need` requests: one with that many left, the soonest free (then the most left). */
export const pickKey = (keys, need) => keys.filter((k) => vtLeft(k) >= need)
  .sort((a, b) => (nextVt.get(a) ?? 0) - (nextVt.get(b) ?? 0) || vtLeft(b) - vtLeft(a))[0] ?? null;
// gap: time between VirusTotal requests (4 a minute); poll: wait before each check of an upload's analysis. Tests swap these.
export const scanner = { run: realScan, version: realVersion, local: localScan, fetch: (...a) => fetch(...a), lookup: (h) => lookup(h), clone: (url) => gitClone(url), gap: 15e3, poll: 60e3 };

// Local scanners, run on every file first: only files they flag go to VirusTotal (clean ones are clean, saving the quota).
// Their hits never delete or punish (only VirusTotal's engines do): they're shown to staff, and alerted on when VirusTotal
// finds nothing. "ClamAV"/"YARA" in repoScanIgnore hide them. If neither scanner works, every file goes to VirusTotal.
const CLAMD = process.env.ONYX_CLAMD_SOCKET ?? '/run/clamav/clamd.ctl';
const YARA_RULES = process.env.ONYX_YARA_RULES ?? new URL('./yara-rules.yarc', import.meta.url).pathname; // compiled by yara-update.sh
const warned = new Set();
const warnOnce = (what, e) => warned.has(what) || (warned.add(what), console.error(`repo scan: ${what} unavailable (${e.message}), skipping it`));
/** clamd's reply to INSTREAM: the signature name, or null if clean. Throws on errors (e.g. over StreamMaxLength). */
export function clamVerdict(reply) {
  const m = /^stream: (.+) FOUND$/.exec(reply);
  if (m) return m[1];
  if (reply === 'stream: OK') return null;
  throw new Error(reply || 'no reply');
}
/** Scan bytes with clamd over its socket (nothing written to disk): the signature name, or null. */
function clamd(buf) {
  return new Promise((resolve, reject) => {
    const s = connect(CLAMD), out = [];
    s.setTimeout(120e3, () => s.destroy(new Error('timed out')));
    s.on('connect', () => {
      s.write('zINSTREAM\0');
      for (let i = 0; i < buf.length; i += 1 << 20) {
        const c = buf.subarray(i, i + (1 << 20)), len = Buffer.alloc(4);
        len.writeUInt32BE(c.length);
        s.write(len); s.write(c);
      }
      s.end(Buffer.alloc(4)); // a zero-length chunk ends the stream
    });
    s.on('data', (d) => out.push(d)).on('error', reject).on('close', () => { try { resolve(clamVerdict(Buffer.concat(out).toString().replace(/\0/g, '').trim())); } catch (e) { reject(e); } });
  });
}
// Rules that describe a file (its language, a PE feature, an API it uses), not malware: they fire on most normal programs.
const YARA_INFO = /^(INFO_|HUNT_|TTP_|ProgramLanguage_|misc_|possible_|ft_|SHA256_Constants$|vmdetect$|embedded_win_api$|NETexecutable|dotnet_)/i;
/** Matching rule names from `yara` output ("rule path" per line; other lines are rules' own printing). */
export const yaraRules = (stdout, path) => [...new Set(stdout.split('\n').filter((l) => l.endsWith(` ${path}`)).map((l) => l.split(' ')[0]).filter((n) => !YARA_INFO.test(n)))];
/** Scan bytes with the compiled YARA rules: matching rule names. The file only exists in RAM (/dev/shm), for the scan. */
async function yara(buf) {
  if (!existsSync(YARA_RULES)) throw new Error(`no rules at ${YARA_RULES}`);
  const tmp = `${existsSync('/dev/shm') ? '/dev/shm' : '/tmp'}/onyx-${randomBytes(8).toString('hex')}`;
  await writeFile(tmp, buf, { mode: 0o600 });
  try {
    return await new Promise((resolve, reject) => execFile('yara', ['-C', '-a', '60', YARA_RULES, tmp], { maxBuffer: 1 << 20 }, (e, stdout) => (e ? reject(e) : resolve(yaraRules(stdout, tmp)))));
  } finally { await rm(tmp, { force: true }); }
}
/** ClamAV and YARA on one file: [{ engine, what }] for each that flags it (empty: clean), or null if neither could check it. */
async function localScan(buf) {
  const [c, y] = await Promise.all([clamd(buf).catch((e) => void warnOnce('ClamAV', e)), yara(buf).catch((e) => void warnOnce('YARA', e))]);
  if (c === undefined && y === undefined) return null; // both failed: no local verdict
  return [...(typeof c === 'string' ? [{ engine: 'ClamAV', what: c }] : []), ...(Array.isArray(y) && y.length ? [{ engine: 'YARA', what: y.join(', ') }] : [])];
}
const POLLS = 3; // an upload's analysis usually takes 1-3 minutes: first checked after 2 polls' wait, then each poll; give up after ~4
const FILE_COST = 3 + POLLS; // the most one file can use: lookup, upload URL, upload, polls
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
/** A VirusTotal API call: its JSON, or null for 404 (file not known). */
async function vt(key, path, init = {}) {
  if (vtLeft(key) <= 0) throw new Error('VirusTotal quota used up (500 a day, 15.5K a month per key)');
  const q = vtQuota[keyId(key)];
  q.dayUsed++; q.monthUsed++; save(); // counted before the call: a failed call still counts
  const slot = Math.max(nextVt.get(key) ?? 0, Date.now());
  nextVt.set(key, slot + scanner.gap);
  if (slot > Date.now()) await sleep(slot - Date.now());
  const res = await scanner.fetch(path.startsWith('https:') ? path : `https://www.virustotal.com/api/v3${path}`, { ...init, headers: { 'x-apikey': key, accept: 'application/json' } });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`VirusTotal ${res.status}: ${(await res.text()).slice(0, 200)}`);
  return res.json();
}
/** GitHub: JSON from the API (token if given), or a file's bytes (no token: downloads may redirect to other hosts). null for 404. */
async function gh(url, token, bytes = false) {
  const headers = { 'user-agent': 'onyx-bot', ...(bytes ? {} : { accept: 'application/vnd.github+json', ...(token ? { authorization: `Bearer ${token}` } : {}) }) };
  const res = await scanner.fetch(url, { headers });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`GitHub ${res.status} on ${url}`);
  return bytes ? Buffer.from(await res.arrayBuffer()) : res.json();
}

// Machine-learning and other nameless guesses don't count: they flag harmless tools far more than signatures do.
// ML_ENGINES: engines that only detect by ML (also filters cached results, which keep names only); ML_RESULT: ML verdicts
// from mixed engines, e.g. Microsoft "…!ml", Symantec "ML.Attribute…", Sophos "ML/PE-A", McAfeeD "Real Protect-LS!…",
// and heuristics with no signature: a bare "Malicious"/"Unsafe"/"Detected", Skyhigh "BehavesLike…", MaxSecure "….susgen",
// Malwarebytes "Malware.Heuristic…", Fortinet "PossibleThreat…", Sangfor "….Save.a", Kingsoft "malware.kb.…".
// Not malware either: riskware, PUA/PUP, hack tools and adware ("RiskWare.GameModding", "HackTool:Win32/AutoKMS", Kaspersky
// "not-a-virus:…"): mod tools, trainers, injectors and activators get those, and they don't steal anything.
// APEX (always a bare "Malicious") and Bkav ("W32.Malware.<hash>", "W32.AIDetectMalware") never name a signature.
export const ML_ENGINES = new Set(['apex', 'bkav', 'cylance', 'sentinelone', 'crowdstrike', 'trapmine', 'deepinstinct', 'elastic', 'secureage', 'cynet', 'paloalto', 'acronis', 'cybereason']);
export const ML_RESULT = /\b(ml|ai|mg)\b|machine.?learn|aidetect|confidence|\bscore\b|^(malicious|unsafe|detected|trojan|malware)$|^ti!|^application\.|behaveslike|susgen|heuristic|possiblethreat|real protect|\bsave\.a\b|^malware\.kb\.|\brisk|\bpu[ap]\b|not-a-virus|hacktool|unwanted|grayware|adware/i;
/** A file's VirusTotal stats and the engines that flag it ({ malicious: [names], suspicious: [names] }), ML detections left out of both. */
const vtResult = (sha256, stats, results = {}) => {
  const ml = { malicious: 0, suspicious: 0 }, engines = { malicious: [], suspicious: [] };
  for (const [k, v] of Object.entries(results)) {
    const name = v?.engine_name ?? k;
    if (!(v?.category in engines)) continue;
    if (ML_ENGINES.has(name.toLowerCase()) || ML_RESULT.test(v.result ?? '')) ml[v.category]++;
    else engines[v.category].push(name);
  }
  return { sha256, stats: { ...stats, malicious: Math.max(0, (stats.malicious ?? 0) - ml.malicious), suspicious: Math.max(0, (stats.suspicious ?? 0) - ml.suspicious) }, engines };
};
/** One file's VirusTotal stats ({ malicious, suspicious, ... }) and flagging engines, uploading it if VirusTotal doesn't know it; stats null if still queued there. */
async function vtFile(key, buf, name) {
  const sha256 = createHash('sha256').update(buf).digest('hex');
  const mem = fileCache.get(sha256);
  if (mem && Date.now() - mem.at < KEEP_MS) return { sha256, stats: mem.stats, engines: mem.engines }; // the same file, seen lately (a fork, a repost)
  const got = await vtFileUncached(key, buf, name, sha256);
  if (got.stats) { fileCache.set(sha256, { at: Date.now(), stats: got.stats, engines: got.engines }); save(); }
  return got;
}
async function vtFileUncached(key, buf, name, sha256) {
  const known = await vt(key, `/files/${sha256}`);
  const k = known?.data?.attributes;
  if (k?.last_analysis_stats) return vtResult(sha256, k.last_analysis_stats, k.last_analysis_results);
  const form = new FormData();
  form.append('file', new Blob([buf]), name);
  const url = buf.length > DIRECT_UPLOAD ? (await vt(key, '/files/upload_url')).data : '/files';
  const { data: { id } } = await vt(key, url, { method: 'POST', body: form });
  for (let i = 0; i < POLLS; i++) {
    await sleep(i ? scanner.poll : scanner.poll * 2);
    const a = await vt(key, `/analyses/${id}`);
    if (a?.data?.attributes?.status === 'completed') return vtResult(sha256, a.data.attributes.stats, a.data.attributes.results);
  }
  return { sha256, stats: null };
}

/**
 * Check owner/repo's executables and scripts (default branch + latest release) on VirusTotal. Returns
 * { level: 'malicious'|'dangerous'|'clean', files: [{ path, sha256, malicious, suspicious }], skipped, partial? }, or throws.
 * partial: stopped early to stay within the VirusTotal quota.
 * Files are only held in memory, never written to disk.
 */
async function realScan(repo, { githubToken, virustotalKey }) {
  const api = `https://api.github.com/repos/${repo}`;
  const info = await gh(api, githubToken);
  if (!info) throw new Error('repo not found');
  const branch = info.default_branch;
  const [tree, rel] = await Promise.all([gh(`${api}/git/trees/${encodeURIComponent(branch)}?recursive=1`, githubToken), gh(`${api}/releases/latest`, githubToken)]);
  const raw = (p) => `https://raw.githubusercontent.com/${repo}/${encodeURIComponent(branch)}/${p.split('/').map(encodeURIComponent).join('/')}`;
  const all = [
    ...(rel?.assets ?? []).map((a) => ({ path: `release ${rel.tag_name}: ${a.name}`, name: a.name, size: a.size, url: a.browser_download_url })),
    ...(tree?.tree ?? []).filter((e) => e.type === 'blob').map((e) => ({ path: e.path, name: e.path.split('/').pop(), size: e.size, url: raw(e.path) })),
  ].map((f) => ({ ...f, kind: kind(f.name) })).filter((f) => f.kind >= 0).sort((a, b) => a.kind - b.kind); // stable: release files first
  const r = await checkFiles(all, virustotalKey, `repo scan ${repo}`);
  const stats = { stars: info.stargazers_count, forks: info.forks_count, created: info.created_at, pushed: info.pushed_at, release: rel?.tag_name ?? null, desc: info.description ?? '' };
  return { ...r, stats };
}

/** Check `all` ([{ path, name, size, url, kind }], best first): up to MAX_FILES of them, with ClamAV and YARA, then VirusTotal. */
async function checkFiles(all, virustotalKey, label) {
  const pick = all.filter((f) => f.size <= MAX_BYTES).slice(0, MAX_FILES);
  const files = [], keys = parseKeys(virustotalKey);
  let tried = 0, failed = 0, noQuota = 0; // failed: couldn't be downloaded; noQuota: clean locally, VirusTotal quota used up
  for (const f of pick) {
    tried++;
    const buf = f.read ? await f.read().catch(() => null) : await gh(f.url, null, true);
    if (!buf) { failed++; continue; }
    const found = f.noLocal ? null : await scanner.local(buf, f.name); // noLocal (pastes): plain text, where local rules only raise false alarms
    if (found && !found.length) { files.push({ path: f.path, sha256: createHash('sha256').update(buf).digest('hex'), malicious: 0, suspicious: 0, localOnly: true }); continue; } // clean here: VirusTotal not asked
    const hits = (found ?? []).map((l) => `${l.engine}: ${l.what}`), local = hits.length ? { local: hits } : {};
    const key = pickKey(keys, FILE_COST); // one key per file: its lookup, upload and polls
    if (!key) { // VirusTotal quota used up: a local hit is still worth showing staff
      noQuota++;
      if (hits.length) files.push({ path: f.path, sha256: createHash('sha256').update(buf).digest('hex'), malicious: 0, suspicious: 0, ...local, pending: true });
      else tried--;
      continue;
    }
    const { sha256, stats, engines } = await vtFile(key, buf, f.name);
    files.push({ path: f.path, sha256, malicious: stats?.malicious ?? 0, suspicious: stats?.suspicious ?? 0, ...(engines ? { engines } : {}), ...local, ...(stats ? {} : { pending: true }) });
  }
  if (noQuota) console.error(`${label}: VirusTotal quota nearly used up, ${noQuota} file(s) not checked`);
  return { ...rank(files), skipped: all.length - tried, ...(failed ? { failed } : {}), ...(noQuota ? { partial: true } : {}) };
}
/** A message's attachments that are executables or scripts, as checkFiles takes them. */
export const attachmentFiles = (message) => [...(message.attachments?.values?.() ?? [])]
  .map((a) => ({ path: a.filename ?? 'file', name: a.filename ?? 'file', size: a.size ?? 0, url: a.url || a.proxyUrl, kind: kind(a.filename ?? '') }))
  .filter((f) => f.kind >= 0 && f.url).sort((a, b) => a.kind - b.kind);

/** { level, files } for `files`, worst first. */
function rank(files) {
  // A single engine's flag (malicious or suspicious) is a false positive: the file counts as clean.
  files = files.map((f) => (f.malicious + f.suspicious === 1 ? { ...f, malicious: 0, suspicious: 0 } : f)).sort((a, b) => b.malicious - a.malicious || b.suspicious - a.suspicious);
  const worst = files[0]?.malicious ?? 0;
  return { level: worst >= MALICIOUS_AT ? 'malicious' : worst > 0 ? 'dangerous' : 'clean', files };
}
const SAME_ENGINE = Object.fromEntries([
  ...['microworld-escan', 'vipre', 'emsisoft', 'gdata', 'arcabit', 'alyac', 'ctx', 'fireeye'].map((n) => [n, 'bitdefender']),
  ...['skyhigh', 'mcafeed', 'trellix'].map((n) => [n, 'mcafee']),
]);
/** Engine names to ignore (the repoScanIgnore setting: separated by commas or new lines), lower-case. */
export const parseIgnore = (s) => new Set(String(s ?? '').split(/[,\n]+/).map((e) => e.trim().toLowerCase()).filter(Boolean));
/** A scan result as this community (guildId) sees it: flags from its ignored engines and on its whitelisted files' hashes don't count. */
export function judge(r, ignore, guildId) {
  const ok = new Set(whitelist[guildId] ?? []);
  if (ok.size) r = { ...r, files: r.files.map((f) => (ok.has(f.sha256) ? { path: f.path, sha256: f.sha256, malicious: 0, suspicious: 0, whitelisted: true } : f)) };
  // Re-ranked even with nothing ignored: cached results may predate the one-engine and no-ML rules.
  const drop = (n) => ignore.has(n.toLowerCase()) || ML_ENGINES.has(n.toLowerCase());
  // One vote per engine: TrendMicro and TrendMicro-HouseCall (McAfee and McAfee-GW-Edition, …) are the same, and so are the
  // ones that license another's (VirusTotal shows BitDefender's verdict up to 8 times under different names).
  const vendor = (n) => { const l = n.toLowerCase(); return SAME_ENGINE[l.split('(')[0]] ?? l.split(/[-(]/)[0]; };
  const engines = (f) => {
    const seen = new Set(), keep = (names) => names.filter((n) => !drop(n) && !seen.has(vendor(n)) && seen.add(vendor(n)));
    const m = keep(f.engines.malicious), s = keep(f.engines.suspicious), less = (n, names, kept) => Math.max(0, n - (names.length - kept.length));
    return { ...f, malicious: less(f.malicious, f.engines.malicious, m), suspicious: less(f.suspicious, f.engines.suspicious, s), engines: { malicious: m, suspicious: s } };
  };
  const local = (f) => { const l = f.local?.filter((x) => !ignore.has(x.split(':')[0].toLowerCase())); const { local: _, ...rest } = f; return l?.length ? { ...rest, local: l } : rest; };
  return { ...r, ...rank(r.files.map(local).map((f) => (f.engines ? engines(f) : f))) };
}

function remember(repo, r) {
  cache.set(repo, { at: Date.now(), checked: Date.now(), ...r });
  for (const [k, v] of cache) if (Date.now() - v.at >= KEEP_MS) cache.delete(k);
  for (const [k, v] of fileCache) if (Date.now() - v.at >= KEEP_MS) fileCache.delete(k);
  save();
  return r;
}
/** A repo's latest push and release tag on GitHub (2 GitHub requests, no VirusTotal). */
async function realVersion(repo, token) {
  const api = `https://api.github.com/repos/${repo}`;
  const [info, rel] = await Promise.all([gh(api, token), gh(`${api}/releases/latest`, token)]);
  if (!info) throw new Error('repo not found');
  return { pushed: info.pushed_at, release: rel?.tag_name ?? null };
}
let queue = Promise.resolve(), queued = 0;
/** Run `job` after the scans before it (the VirusTotal rate limit is shared). */
function enqueue(job) {
  if (queued >= MAX_QUEUE) return Promise.reject(new Error('too many scans waiting'));
  queued++;
  const p = queue.then(job).finally(() => queued--);
  queue = p.catch(() => {});
  return p;
}
/** Scan one repo at a time (the VirusTotal rate limit is shared); reuses a result for CACHE_MS unless `force`. */
async function scan(repo, keys, force = false) {
  const hit = cache.get(repo), now = Date.now();
  if (!force && hit && now - hit.at < KEEP_MS) {
    if (now - (hit.checked ?? hit.at) < CACHE_MS) return hit;
    const v = await scanner.version(repo, keys.githubToken).catch(() => null); // can't tell: scan it again
    if (v && hit.stats && v.pushed === hit.stats.pushed && v.release === hit.stats.release) { hit.checked = now; save(); return hit; } // unchanged
  }
  return enqueue(() => scanner.run(repo, keys)).then((r) => (r.partial ? r : remember(repo, r))); // cut short by the quota: checked again next time
}

const isStaff = (guild, m) => guild.ownerId === m.id || ['Administrator', 'ManageGuild', 'ModerateMembers'].some((p) => m.permissions.has(PermissionFlags[p]));
const vtLink = (f) => `<https://www.virustotal.com/gui/file/${f.sha256}>`;

// The public malware notice, by language. h: the link's host (null: an attached file); what: the link or file; t: when it was posted.
const NOTICE = {
  en: {
    bad: (u, h) => `# ❌ ${u}, the ${h ? `${h} link` : 'file'} you posted earlier had malware.\n## Don't download or run anything from it.`,
    sus: (u, h) => `# ⚠️ ${u}, ${h ? `a file in the ${h} link` : 'the file'} you posted earlier was flagged by an antivirus.\n## It may be a false alarm, but be careful downloading or running anything from it.`,
    earlier: (h, what, t) => `\nThis is about ${h ? `the link to ${what}` : `the file ${what}`} you posted ${t}. ${h ? 'Links are' : 'Files are'} checked for malware after they're posted, which can take a while, so this can happen when you're not online.`,
    acts: { w: 'you have been warned', t: (d) => `you have been timed out for ${d}`, k: 'you have been kicked', b: 'you have been banned', rn: 'you have been renamed', del: 'your message was removed' },
    and: ' and ', safety: (a) => ` For the community's safety, ${a}.`,
  },
  'pt-PT': {
    bad: (u, h) => `# ❌ ${u}, ${h ? `o link do ${h}` : 'o ficheiro'} que publicaste anteriormente continha malware.\n## Não descarregues nem executes nada dele.`,
    sus: (u, h) => `# ⚠️ ${u}, ${h ? `um ficheiro no link do ${h}` : 'o ficheiro'} que publicaste anteriormente foi assinalado por um antivírus.\n## Pode ser um falso alarme, mas tem cuidado ao descarregar ou executar qualquer coisa dele.`,
    earlier: (h, what, t) => `\nIsto diz respeito ${h ? `ao link para ${what}` : `ao ficheiro ${what}`} que publicaste ${t}. Os ${h ? 'links' : 'ficheiros'} são analisados à procura de malware depois de serem publicados, o que pode demorar algum tempo, por isso isto pode acontecer quando não estás online.`,
    acts: { w: 'recebeste um aviso', t: (d) => `foste silenciado durante ${d}`, k: 'foste expulso', b: 'foste banido', rn: 'o teu nome foi alterado', del: 'a tua mensagem foi removida' },
    and: ' e ', safety: (a) => ` Para a segurança da comunidade, ${a}.`,
  },
  'pt-BR': {
    bad: (u, h) => `# ❌ ${u}, ${h ? `o link do ${h}` : 'o arquivo'} que você postou antes continha malware.\n## Não baixe nem execute nada dele.`,
    sus: (u, h) => `# ⚠️ ${u}, ${h ? `um arquivo no link do ${h}` : 'o arquivo'} que você postou antes foi sinalizado por um antivírus.\n## Pode ser um alarme falso, mas tenha cuidado ao baixar ou executar qualquer coisa dele.`,
    earlier: (h, what, t) => `\nIsso se refere ${h ? `ao link para ${what}` : `ao arquivo ${what}`} que você postou ${t}. Os ${h ? 'links' : 'arquivos'} são verificados em busca de malware depois de postados, o que pode demorar, então isso pode acontecer quando você não está online.`,
    acts: { w: 'você recebeu um aviso', t: (d) => `você foi silenciado por ${d}`, k: 'você foi expulso', b: 'você foi banido', rn: 'seu nome foi alterado', del: 'sua mensagem foi removida' },
    and: ' e ', safety: (a) => ` Para a segurança da comunidade, ${a}.`,
  },
  es: {
    bad: (u, h) => `# ❌ ${u}, ${h ? `el enlace de ${h}` : 'el archivo'} que publicaste antes contenía malware.\n## No descargues ni ejecutes nada de él.`,
    sus: (u, h) => `# ⚠️ ${u}, ${h ? `un archivo del enlace de ${h}` : 'el archivo'} que publicaste antes fue marcado por un antivirus.\n## Puede ser una falsa alarma, pero ten cuidado al descargar o ejecutar cualquier cosa de él.`,
    earlier: (h, what, t) => `\nEsto se refiere ${h ? `al enlace a ${what}` : `al archivo ${what}`} que publicaste ${t}. Los ${h ? 'enlaces' : 'archivos'} se analizan en busca de malware después de publicarse, lo que puede tardar, así que esto puede pasar cuando no estás conectado.`,
    acts: { w: 'has recibido una advertencia', t: (d) => `has sido silenciado durante ${d}`, k: 'has sido expulsado', b: 'has sido baneado', rn: 'se ha cambiado tu nombre', del: 'tu mensaje ha sido eliminado' },
    and: ' y ', safety: (a) => ` Por la seguridad de la comunidad, ${a}.`,
  },
  fr: {
    bad: (u, h) => `# ❌ ${u}, ${h ? `le lien ${h}` : 'le fichier'} que tu as publié plus tôt contenait un malware.\n## Ne télécharge et n'exécute rien qui en provient.`,
    sus: (u, h) => `# ⚠️ ${u}, ${h ? `un fichier du lien ${h}` : 'le fichier'} que tu as publié plus tôt a été signalé par un antivirus.\n## C'est peut-être une fausse alerte, mais fais attention avant de télécharger ou d'exécuter quoi que ce soit qui en provient.`,
    earlier: (h, what, t) => `\nCela concerne ${h ? `le lien vers ${what}` : `le fichier ${what}`} que tu as publié ${t}. Les ${h ? 'liens' : 'fichiers'} sont analysés après leur publication, ce qui peut prendre du temps, donc cela peut arriver quand tu n'es pas en ligne.`,
    acts: { w: 'tu as reçu un avertissement', t: (d) => `tu as été exclu temporairement pendant ${d}`, k: 'tu as été expulsé', b: 'tu as été banni', rn: 'ton pseudo a été changé', del: 'ton message a été supprimé' },
    and: ' et ', safety: (a) => ` Pour la sécurité de la communauté, ${a}.`,
  },
  de: {
    bad: (u, h) => `# ❌ ${u}, ${h ? `in dem ${h}-Link, den` : 'in der Datei, die'} du vorhin gepostet hast, war Malware.\n## Lade nichts davon herunter und führe nichts davon aus.`,
    sus: (u, h) => `# ⚠️ ${u}, ${h ? `eine Datei in dem ${h}-Link, den` : 'die Datei, die'} du vorhin gepostet hast, wurde von einem Virenscanner gemeldet.\n## Es kann ein Fehlalarm sein, aber sei vorsichtig, wenn du etwas davon herunterlädst oder ausführst.`,
    earlier: (h, what, t) => `\nEs geht um ${h ? `den Link zu ${what}, den` : `die Datei ${what}, die`} du ${t} gepostet hast. ${h ? 'Links' : 'Dateien'} werden nach dem Posten auf Malware geprüft, was dauern kann, daher kann das auch passieren, wenn du nicht online bist.`,
    acts: { w: 'du wurdest verwarnt', t: (d) => `du hast einen Timeout von ${d} erhalten`, k: 'du wurdest gekickt', b: 'du wurdest gebannt', rn: 'dein Name wurde geändert', del: 'deine Nachricht wurde entfernt' },
    and: ' und ', safety: (a) => ` Zur Sicherheit der Community: ${a}.`,
  },
  it: {
    bad: (u, h) => `# ❌ ${u}, ${h ? `il link ${h}` : 'il file'} che hai pubblicato prima conteneva malware.\n## Non scaricare né eseguire nulla da lì.`,
    sus: (u, h) => `# ⚠️ ${u}, ${h ? `un file nel link ${h}` : 'il file'} che hai pubblicato prima è stato segnalato da un antivirus.\n## Potrebbe essere un falso allarme, ma fai attenzione a scaricare o eseguire qualsiasi cosa da lì.`,
    earlier: (h, what, t) => `\nSi tratta ${h ? `del link a ${what}` : `del file ${what}`} che hai pubblicato ${t}. I ${h ? 'link' : 'file'} vengono controllati dopo la pubblicazione, il che può richiedere tempo, quindi può succedere anche quando non sei online.`,
    acts: { w: 'hai ricevuto un avvertimento', t: (d) => `sei stato silenziato per ${d}`, k: 'sei stato espulso', b: 'sei stato bannato', rn: 'il tuo nome è stato cambiato', del: 'il tuo messaggio è stato rimosso' },
    and: ' e ', safety: (a) => ` Per la sicurezza della community, ${a}.`,
  },
};
const FLAG_LANG = { PT: 'pt-PT', AO: 'pt-PT', MZ: 'pt-PT', CV: 'pt-PT', BR: 'pt-BR', ES: 'es', MX: 'es', AR: 'es', CO: 'es', CL: 'es', PE: 'es', VE: 'es', UY: 'es', FR: 'fr', DE: 'de', AT: 'de', IT: 'it' };
/** The notice's language: the first flag emoji in the channel's name (🇵🇹 → pt-PT), else English (US). */
export function noticeLang(channelName = '') {
  const flag = channelName.match(/[\u{1F1E6}-\u{1F1FF}]{2}/u)?.[0];
  return FLAG_LANG[flag && [...flag].map((c) => String.fromCharCode(c.codePointAt(0) - 0x1F1E6 + 65)).join('')] ?? 'en';
}
/** Who flags a file: VirusTotal's engine count, then the local scanners' signatures. */
const flaggedHow = (f, n = `${f.malicious} engines`) => (f.local ? `${f.malicious || f.suspicious ? `${n}; ` : f.pending ? '' : 'VirusTotal: clean; '}${f.local.join('; ').replace(/`/g, "'").slice(0, 200)}` : n);

const ts = (iso) => (iso ? `<t:${Math.floor(Date.parse(iso) / 1000)}:D>` : '?');
/** "owner/repo" from github.com/owner/repo or owner/repo, lower-case; or null. */
const repoArg = (text) => repoLinks(text)[0] ?? (/^[\w-]{1,39}\/[\w.-]{1,100}$/.test(text) ? text.replace(/\.git$/i, '').toLowerCase() : null);
const isWhitelisted = (guildId, repo) => (whitelist[guildId] ?? []).includes(repo);

const SHA256 = /^[0-9a-f]{64}$/;
const wlShow = (e) => (SHA256.test(e) ? `file \`${e}\`` : `<https://github.com/${e}>`);
const LISTS = {
  whitelist: { list: whitelist, other: blacklist, icon: '✅', about: 'Malguard skips these repos; these files count as clean', done: 'Whitelisted', repo: "Malguard won't check links to it", file: 'Malguard counts that file as clean' },
  blacklist: { list: blacklist, other: whitelist, icon: '⛔', about: 'messages with these repos or files are deleted, without a punishment', done: 'Blacklisted', repo: 'messages linking it are deleted, without a punishment', file: 'messages with that file are deleted, without a punishment' },
};
/** %mal whitelist|blacklist [repo or sha256]: adds the repo or file hash to (or removes it from) this community's list, or shows it. Returns { text } or { error }. */
export function malListCommand(which, args, guildId, PREFIX) {
  const L = LISTS[which], list = L.list[guildId] ?? [];
  if (!args.length) return { text: list.length ? `${L.icon} **${which === 'whitelist' ? 'Whitelist' : 'Blacklist'}** (${L.about}):\n${list.map(wlShow).join('\n')}`.slice(0, 2000) : `Nothing ${L.done.toLowerCase()}. Add a repo or file with \`${PREFIX}mal ${which} <github.com/owner/repo or sha256>\`.` };
  const a = args.join(' ').trim(), hash = SHA256.test(a.toLowerCase()) && a.toLowerCase(), item = hash || repoArg(a);
  if (!item) return { error: `Usage: \`${PREFIX}mal ${which} [github.com/owner/repo or sha256]\`` };
  const on = !list.includes(item);
  const put = (l, items) => { if (items.length) l[guildId] = items; else delete l[guildId]; };
  put(L.list, on ? [...list, item] : list.filter((r) => r !== item));
  if (on) put(L.other, (L.other[guildId] ?? []).filter((r) => r !== item)); // never on both
  save();
  return { text: on ? `${L.icon} ${L.done} ${wlShow(item)}: ${hash ? L.file : L.repo}. Run the same command again to undo.` : `🗑️ Removed ${wlShow(item)} from the ${which}.` };
}

// %mal: other targets than GitHub. Radicle seeds serve their repos to plain git at https://<seed>/<RID without "rad:">.git.
const RAD_SEED = 'seed.radicle.dev';
/**
 * What %mal scans in `text`: { kind: 'github', repo }, { kind: 'zip', url, label }, or { kind: 'git', url, label } (a Radicle
 * repo, rad:z… or a web link to one, or any https Git repo); null if none.
 */
export function malTarget(text, hosts = GIT_HOSTS_DEFAULT) {
  text = text.trim();
  const [rad] = radLinks(text);
  if (rad) return rad;
  let u = null;
  try { u = new URL(/^[a-z][\w+.-]*:/i.test(text) ? text : `https://${text}`); } catch {}
  if (u?.protocol === 'https:' && /\.zip$/i.test(u.pathname)) return { kind: 'zip', url: u.href, label: `<${u.href}>` };
  const [cb] = gitLinks(text, hosts);
  if (cb) return cb;
  const repo = repoArg(text);
  if (repo) return { kind: 'github', repo };
  if (u?.protocol === 'https:' && /^https:\/\//i.test(text) && u.pathname.length > 1) return { kind: 'git', url: u.href, label: `<${u.href}>` };
  return null;
}
// rad:z… (a repo ID), alone or in an explorer link; /nodes/<seed>/ in the link says which seed has it.
const RAD = /(?:https?:\/\/[\w.-]+\/nodes\/([\w.-]+)\/)?rad(?::|%3A)(z[1-9A-HJ-NP-Za-km-z]{20,60})(?![\w])/gi;
/** The Radicle repos in `text`, as %mal targets: [{ kind: 'git', url, label, key, link }], unique. */
export function radLinks(text) {
  const out = new Map();
  for (const [, seed, rid] of String(text ?? '').matchAll(RAD)) if (!out.has(rid)) {
    const host = seed ?? RAD_SEED;
    out.set(rid, { kind: 'git', url: `https://${host}/${rid}.git`, label: `rad:${rid}`, key: `rad:${rid}`, link: `https://app.radicle.xyz/nodes/${host}/rad:${rid}` });
  }
  return [...out.values()].slice(0, MAX_PER_MESSAGE);
}
// Forgejo/Gitea instances (the repoScanHosts setting, Settings › Moderation): <host>/<owner>/<repo> is cloned like Radicle repos, plus its
// latest release's downloads (their API); owners that are the instance's own pages aren't repos.
export const GIT_HOSTS_DEFAULT = 'codeberg.org, git.gtahub.st';
const NOT_CB = new Set(['user', 'explore', 'api', 'assets', 'repo', 'org', 'notifications', 'admin', 'avatars', 'attachments', 'issues', 'pulls', 'milestones']);
/** The repoScanHosts setting (separated by commas, spaces or new lines; unset: the default) as lower-case hostnames. */
export const parseHosts = (s) => [...new Set(String(s ?? GIT_HOSTS_DEFAULT).toLowerCase().split(/[\s,]+/).map((h) => h.replace(/^https?:\/\//, '').replace(/\/.*$/, '')).filter((h) => /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(h)))];
/** The repos on the Git `hosts` (a repoScanHosts setting) in `text`, as %mal targets: [{ kind: 'git', host, url, label, key, link, releases }], lower-case, unique. */
export function gitLinks(text, hosts = GIT_HOSTS_DEFAULT) {
  const out = new Map();
  for (const host of parseHosts(hosts)) {
    const re = new RegExp(`(?<![\\w.-])(?:https?:\\/\\/)?${host.replace(/\./g, '\\.')}\\/([\\w.-]{1,40})\\/([\\w.-]{1,100})`, 'giu');
    for (const [, owner, name] of String(text ?? '').matchAll(re)) {
      const repo = `${owner}/${name.replace(/\.git$/i, '').replace(/[.,!?)]+$/, '')}`.toLowerCase(), key = `${host}/${repo}`;
      if (!NOT_CB.has(owner.toLowerCase()) && !out.has(key)) out.set(key, { kind: 'git', host: host === 'codeberg.org' ? 'Codeberg' : host, url: `https://${key}.git`, label: key, key, link: `https://${key}`, releases: `https://${host}/api/v1/repos/${repo}/releases/latest` });
    }
  }
  return [...out.values()].slice(0, MAX_PER_MESSAGE);
}
/** Throws if `url`'s host is this machine or on a private network: %mal mustn't reach inside the server's LAN. */
async function publicHost(url) {
  // shortcut: checks the first address only, and not redirects (fetch follows them; git only on the first request); upgrade if non-mods get %mal
  const { address } = await scanner.lookup(new URL(url).hostname);
  if (/^(0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|::1?$|::ffff:|f[cd]|fe[89ab])/i.test(address)) throw new Error('that address is on a private network');
}
/** A ZIP's executables and scripts, as checkFiles takes them; each is only unpacked (in memory) when read. Throws if it isn't a ZIP. */
export function zipFiles(buf, label = '') {
  const end = buf.lastIndexOf(Buffer.from([0x50, 0x4b, 5, 6])); // end of central directory
  if (end < 0 || end + 22 > buf.length) throw new Error('not a ZIP file');
  const out = [];
  for (let i = 0, n = buf.readUInt16LE(end + 10), p = buf.readUInt32LE(end + 16); i < n && p + 46 <= buf.length && buf.readUInt32LE(p) === 0x02014b50; i++) {
    const flags = buf.readUInt16LE(p + 8), method = buf.readUInt16LE(p + 10), csize = buf.readUInt32LE(p + 20), size = buf.readUInt32LE(p + 24);
    const nl = buf.readUInt16LE(p + 28), off = buf.readUInt32LE(p + 42), path = buf.toString('utf8', p + 46, p + 46 + nl);
    p += 46 + nl + buf.readUInt16LE(p + 30) + buf.readUInt16LE(p + 32);
    const name = path.split('/').pop();
    if (!name || kind(name) < 0) continue;
    out.push({ path: `${label}${path}`, name, size, kind: kind(name), read: async () => {
      if (flags & 1 || off + 30 > buf.length) return null; // encrypted, or broken
      const at = off + 30 + buf.readUInt16LE(off + 26) + buf.readUInt16LE(off + 28), raw = buf.subarray(at, at + csize);
      return method === 0 ? raw : method === 8 ? inflateRawSync(raw, { maxOutputLength: MAX_BYTES }) : null; // the limit stops ZIP bombs
    } });
  }
  return out.sort((a, b) => a.kind - b.kind);
}
/** Clone `url` (https only, newest commit only, no hooks, LFS or symlinks) into a new temp folder: its path. */
async function gitClone(url) {
  const dir = await mkdtemp(join(tmpdir(), 'onyx-git-'));
  const args = ['-c', 'protocol.allow=never', '-c', 'protocol.https.allow=always', '-c', 'core.symlinks=false', '-c', 'credential.helper=', '-c', 'core.hooksPath=/dev/null',
    'clone', '-q', '--depth=1', '--single-branch', '--no-tags', '--', url, dir];
  const env = { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_ASKPASS: 'false', SSH_ASKPASS: 'false', GIT_LFS_SKIP_SMUDGE: '1', GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' };
  try {
    let big = false, watch;
    await new Promise((resolve, reject) => {
      const git = execFile('git', args, { timeout: 180e3, env }, (e, _, err) => {
        clearInterval(watch);
        if (!e) return resolve();
        reject(new Error(big ? `repo over ${MAX_CLONE / 1e6} MB` : e.killed ? 'git clone timed out' : /could not read Username|not found/i.test(err) ? 'repo not found (or private)' : String(err).trim().split('\n').pop() || e.message));
      });
      // Anyone can post a repo link: stop the clone once it's too big for this machine (checked every second).
      watch = setInterval(() => execFile('du', ['-sb', dir], (e, out) => { if (!e && parseInt(out, 10) > MAX_CLONE) { big = true; git.kill(); } }), 1e3);
    });
  } catch (e) { await rm(dir, { recursive: true, force: true }); throw e; }
  return dir;
}
/** A cloned repo's executables and scripts, as checkFiles takes them. */
async function dirFiles(dir) {
  const all = (await readdir(dir, { recursive: true, withFileTypes: true })).filter((e) => e.isFile() && kind(e.name) >= 0)
    .map((e) => join(e.parentPath, e.name)).filter((f) => !relative(dir, f).startsWith('.git/'));
  return (await Promise.all(all.map(async (f) => ({ path: relative(dir, f), name: f.split('/').pop(), size: (await stat(f)).size, kind: kind(f.split('/').pop()), read: () => readFile(f) }))))
    .sort((a, b) => a.kind - b.kind);
}
/** Scan a ZIP or a non-GitHub Git repo. Repos with a `key` (Radicle, Codeberg…) are reused for CACHE_MS unless `force`; files' VirusTotal results always are. */
function scanOther(t, keys, force = false) {
  const hit = t.key && cache.get(t.key);
  if (!force && hit && Date.now() - hit.at < CACHE_MS) return Promise.resolve(hit);
  return enqueue(async () => {
    if (t.kind === 'zip') {
      await publicHost(t.url);
      const buf = await gh(t.url, null, true);
      if (!buf) throw new Error('file not found');
      if (buf.length > MAX_BYTES) throw new Error('over 100 MB');
      return checkFiles(zipFiles(buf), keys.virustotalKey, `%mal ${t.label}`);
    }
    await publicHost(t.url);
    const rel = t.releases && (await gh(t.releases, null).catch(() => null)); // none, or the API is down: the repo alone
    const assets = (rel?.assets ?? []).map((a) => ({ path: `release ${rel.tag_name}: ${a.name}`, name: a.name, size: a.size, url: a.browser_download_url, kind: kind(a.name) })).filter((f) => f.kind >= 0);
    const dir = await scanner.clone(t.url);
    try { return await checkFiles([...assets, ...(await dirFiles(dir))].sort((a, b) => a.kind - b.kind), keys.virustotalKey, `scan ${t.label}`); } finally { await rm(dir, { recursive: true, force: true }); }
  }).then((r) => (t.key && !r.partial ? remember(t.key, r) : r)); // cut short by the quota: checked again next time
}

/**
 * %mal <GitHub/Radicle/Git repo or .zip link> [-f|--force], or with a .zip in `attachments` (the command's or the replied-to
 * message's): scans it and returns { text } with what was checked and every hit, or { error }. -f: GitHub repos are cached.
 */
export async function malCommand(args, opts, PREFIX, guildId, attachments = []) { // -f also redoes a Radicle or Codeberg repo
  const force = args.some((a) => /^(-f|--force)$/i.test(a)), rest = args.filter((a) => !/^(-f|--force)$/i.test(a)).join(' ');
  const zip = !rest && attachments.find((a) => /\.zip$/i.test(a.filename ?? ''));
  const t = zip ? { kind: 'zip', url: zip.url || zip.proxyUrl, label: `\`${zip.filename.replace(/`/g, "'")}\`` } : malTarget(rest, opts.repoScanHosts);
  if (!t) return { error: `Usage: \`${PREFIX}mal <GitHub, Radicle or Git repo, or .zip link> [-f]\`, or attach (or reply to) a .zip.` };
  if (zip && zip.size > MAX_BYTES) return { error: '❌ That ZIP is over 100 MB.' };
  if (!opts.virustotalKey) return { error: '❌ No VirusTotal API key set (web UI › Settings › Moderation).' };
  let r;
  const ignore = parseIgnore(opts.repoScanIgnore), keys = { githubToken: opts.githubToken, virustotalKey: opts.virustotalKey };
  const what = t.repo ? `github.com/${t.repo}` : t.label;
  try { r = judge(await (t.repo ? scan(t.repo, keys, force) : scanOther(t, keys, force)), ignore, guildId); } catch (e) { return { error: `❌ Couldn't scan ${what}: ${e.message}` }; }
  const s = r.stats;
  const none = !r.files.length && r.skipped + (r.failed ?? 0) > 0; // nothing checked: no verdict, not "clean"
  const head = `🧪 **${t.repo ? `<https://github.com/${t.repo}>` : t.label}**: **${none ? 'not checked' : r.level}**${r.partial && !none ? ' (incomplete)' : ''}`
    + (s ? `\n⭐ ${s.stars} · 🍴 ${s.forks} · created ${ts(s.created)} · last push ${ts(s.pushed)} · latest release ${s.release ? `\`${s.release.replace(/`/g, "'")}\`` : 'none'}${s.desc ? `\n> ${s.desc.replace(/\s+/g, ' ').slice(0, 200)}` : ''}` : '');
  // A local flag on a file VirusTotal then calls clean is a false alarm: counted, not listed.
  const hits = r.files.filter((f) => f.malicious || f.suspicious || (f.local && f.pending)), cleared = r.files.filter((f) => f.local && !hits.includes(f)).length;
  const lines = hits.slice(0, 10).map((f) => `\`${f.path.replace(/`/g, "'")}\`: ${flaggedHow(f, `${f.malicious} malicious, ${f.suspicious} suspicious`)} ${vtLink(f)}`);
  const pending = r.files.filter((f) => f.pending).length;
  const body = `\n${coverage(r)}${pending ? ` ${pending} still being analysed.` : ''}`
    + (hits.length ? `\nHits:\n${lines.join('\n')}${hits.length > 10 ? `\n…and ${hits.length - 10} more` : ''}` : r.files.length ? '\nNo engine flags any of them.' : '')
    + (cleared ? `\n${cleared} file(s) ClamAV/YARA flagged were cleared by VirusTotal (false alarms).` : '');
  const wl = t.repo && isWhitelisted(guildId, t.repo) ? '\n✅ Whitelisted here: Malguard skips it.' : t.repo && blacklist[guildId]?.includes(t.repo) ? '\n⛔ Blacklisted here: messages linking it are deleted.' : '';
  const wlf = r.files.filter((f) => f.whitelisted).length;
  const ig = (wlf ? `\n✅ ${wlf} whitelisted file(s) counted as clean.` : '') + (ignore.size ? `\nIgnoring ${ignore.size} VirusTotal engine(s) (Settings › Moderation).` : '');
  return { text: (head + body + wl + ig).slice(0, 2000) };
}

/** How much of a repo was checked: all, only some (and why), or none (an error). */
export function coverage(r) {
  const checked = r.files.length, failed = r.failed ?? 0, total = checked + r.skipped + failed;
  if (!total) return 'No executable or script files to check.';
  const why = [r.partial && 'the VirusTotal quota ran out', failed && `${failed} couldn't be downloaded or unpacked`,
    r.skipped && !r.partial && 'the rest are over 100 MB or past the 100-file limit'].filter(Boolean).join('; ');
  if (!checked) return `❌ The scan failed: none of the ${total} executable/script file(s) could be checked${why ? ` (${why})` : ''}. Try again later with \`-f\`.`;
  if (checked < total) return `⚠️ Only ${checked} of ${total} executable/script file(s) were checked${why ? ` (${why})` : ''}, so this isn't the full picture.`;
  return r.files.some((f) => f.localOnly) ? `ClamAV and YARA checked all ${checked} executable/script file(s); only the ones they flag go to VirusTotal.` : `VirusTotal checked all ${checked} executable/script file(s).`;
}

/** Run a punishment step (from resolveAlias) on the author; DMs them. Returns whether it worked. */
async function punish({ action, dur, nick }, { guild, member, client, reason, dm, opts }) {
  const by = client.user?.id, via = 'Malguard';
  if (action === 'rn') return member.edit({ nick: nickFrom(nick, member) || null, reason: `Malguard: ${reason}`.slice(0, 500) }).then(() => true, () => false);
  if (action === 'w') return warnMember({ guild, target: member, targetId: member.id, reason, by, dm, autoActions: opts.autoActions, via }).then(() => true, () => false);
  if (action === 't') {
    const ok = await member.timeout(parseDuration(dur), `Malguard: ${reason}`).then(() => true, () => false);
    if (ok) logAction(guild.id, member.id, { action: 't', dur, reason, by, via }), await dm(`🔇 You were timed out in **${guild.name}** for ${dur}: ${reason}.`);
    return ok;
  }
  const ban = action === 'b', names = namesOf(member); // before: the library forgets a kicked/banned user
  await dm(`${ban ? '🔨 You were banned from' : '👢 You were kicked from'} **${guild.name}**${ban && dur ? ` for ${dur}` : ''}: ${reason}.`); // first, while we share a server
  const ok = await (ban ? guild.ban(member.id, banOptions(`Malguard: ${reason}`.slice(0, 500), dur)) : member.kick(`Malguard: ${reason}`.slice(0, 500))).then(() => true, () => false);
  if (ok) logAction(guild.id, member.id, { action, dur: dur ?? undefined, reason, by, names, via });
  return ok;
}

/** Delete a message with something blacklisted (even with the scan off), without a punishment; else check its GitHub, Codeberg and Radicle repo links (its pastes' too), linked pastes and attached executables/scripts (opts: the community's settings). Runs in the background; never throws. */
export async function checkRepos(message, opts = {}) {
  if (!message.guild || message.author.bot) return;
  const on = opts.repoScan === true && opts.virustotalKey, black = blacklist[message.guild.id] ?? [];
  if (!on && !black.length) return;
  const keys = { githubToken: opts.githubToken, virustotalKey: opts.virustotalKey };
  const content = [message.content, ...(message.pastes ?? []).map((p) => p.text)].join('\n'); // linked pastes count as part of the message (pastes.js)
  let repos = [ // what each link is: its name in messages, and how to scan it
    ...repoLinks(content).filter((r) => !isWhitelisted(message.guild.id, r)).map((r) => ({ host: 'GitHub', label: `github.com/${r}`, link: `https://github.com/${r}`, scan: () => scan(r, keys) })),
    ...radLinks(content).map((t) => ({ host: 'Radicle', label: t.label, link: t.link, scan: () => scanOther(t, keys) })),
    ...gitLinks(content, opts.repoScanHosts).map((t) => ({ host: t.host, label: t.label, link: t.link, scan: () => scanOther(t, keys) })),
  ], attached = [...attachmentFiles(message), ...(message.pastes ?? [])];
  const listed = repoLinks(content, Infinity).find((r) => black.includes(r));
  if (!listed && !repos.length && !attached.length) return;
  const guild = message.guild, client = message.client;
  const member = message.member ?? (await guild.members.resolve(message.author.id).catch(() => null));
  if (!member || isStaff(guild, member)) return;
  const jump = `${client.instance?.endpoints?.webapp ?? 'https://web.fluxer.app'}/channels/${guild.id}/${message.channelId}/${message.id}`;
  const alert = (text) => opts.repoScanAlert && client.channels.send(opts.repoScanAlert, text).catch((e) => console.error(`repo scan alert: ${e.message}`));
  // Malicious: `repoScanPing` (a role ID, Settings › Moderation) is mentioned, and only it.
  const ping = (content, level) => (level === 'malicious' && opts.repoScanPing ? { content: `<@&${opts.repoScanPing}> ${content}`, allowedMentions: { roles: [opts.repoScanPing] } } : { content, allowedMentions: { parse: [] } });
  const dm = (t) => member.user.createDM().then((c) => c.send(t)).catch(() => {});
  const block = async (what) => {
    const ok = await message.delete().then(() => true, () => false);
    if (ok) await dm(`🛡️ Your message in **${guild.name}** was removed: ${what} is on this server's blacklist.`);
    await alert(ping(`🧪 **Malguard (blacklist):** <@${member.id}> posted ${what} in <#${message.channelId}>${ok ? '' : ` (${jump})`}. I ${ok ? 'deleted the message' : "couldn't delete the message (check my permissions)"}.`));
  };
  if (listed) return block(wlShow(listed));
  if (black.some((e) => SHA256.test(e))) for (const f of attached) { // before the scan: it can take minutes, or fail
    if (f.size > MAX_BYTES) continue;
    const buf = await (f.read ? f.read() : gh(f.url, null, true)).catch(() => null);
    if (!buf) continue;
    f.read = async () => buf; // the scan needn't download it again
    if (black.includes(createHash('sha256').update(buf).digest('hex'))) return block(`the file \`${f.path.replace(/`/g, "'")}\``);
  }
  if (!on) return;
  // Members with a role named VIP: their links (repos and linked pastes) aren't scanned, only their attachments.
  if ((member.roles?.roleIds ?? []).some((id) => /^vip$/i.test(guild.roles?.get?.(id)?.name ?? ''))) { repos = []; attached = attachmentFiles(message); if (!attached.length) return; }
  for (const repo of [...repos, ...(attached.length ? [null] : [])]) { // null: the message's attachments
    let r;
    try { r = judge(repo ? await repo.scan() : await checkFiles(attached, opts.virustotalKey, `attachment scan ${message.id}`), parseIgnore(opts.repoScanIgnore), message.guild.id); } catch (e) { console.error(`${repo ? `repo scan ${repo.label}` : 'attachment scan'}: ${e.message}`); continue; }
    const hit = repo && r.files.find((f) => black.includes(f.sha256));
    if (hit) return block(`<${repo.link}> (with the file \`${hit.path.replace(/`/g, "'")}\`)`);
    if (r.level !== 'malicious' && r.level !== 'dangerous') {
      const sus = r.files.filter((f) => f.local && f.pending).slice(0, 3); // flagged on this machine, VirusTotal no verdict yet: staff decide, the message stays. VirusTotal-clean ones are false alarms: no alert
      if (sus.length) await alert(ping(`🧪 **Malguard (${repo ? 'repo' : 'attachment'}):** <@${member.id}> posted ${repo ? `<${repo.link}>` : `\`${sus[0].path.replace(/`/g, "'")}\``} in <#${message.channelId}> at <t:${Math.floor((message.createdAt?.getTime() ?? Date.now()) / 1000)}:f> (${jump}): flagged by ClamAV/YARA, and VirusTotal has no verdict yet (quota used up or still analysing), so I left the message alone.\n${coverage(r)}\nFlagged:\n${sus.map((f) => `\`${f.path.replace(/`/g, "'")}\`: ${flaggedHow(f)} ${vtLink(f)}`).join('\n')}`, 'dangerous'));
      continue;
    }
    const worst = r.files[0], file = `\`${worst.path.replace(/`/g, "'")}\``;
    const detail = `${repo ? `${repo.label}: ${worst.path}` : `attached ${worst.path}`} flagged by ${worst.malicious} VirusTotal engines`;
    const bad = r.level === 'malicious', deleted = bad && (await message.delete().then(() => true, () => false)); // dangerous: never deleted
    let done = deleted ? 'deleted the message' : bad ? "couldn't delete the message" : 'left the message (dangerous, not malicious)', L = NOTICE[noticeLang(guild.channels?.get?.(message.channelId)?.name)], applied = deleted ? [L.acts.del] : [];
    const script = punishScript(opts, r.level), al = script && resolveAlias(script.split(' = ')[0], guild.id, member.id, script);
    if (al) {
      const reason = `${al.reason.startsWith('No reason provided') ? `${r.level === 'malicious' ? 'Malicious' : 'Dangerous'} ${repo ? `${repo.host} repo` : 'attachment'}` : al.reason} (${detail})`;
      const ok = await punish(al, { guild, member, client, reason, dm, opts });
      if (ok && al.violation) addViolation(al.violation.key, al.violation.at, al.violation.expires, al.action === 'k' || al.action === 'b'); // counts towards its escalation
      if (ok) applied.unshift(al.action === 't' ? L.acts.t(al.dur) : L.acts[al.action]);
      done += ok ? `, ${{ w: 'warned the author', t: `timed the author out for ${al.dur}`, k: 'kicked the author', b: `banned the author${al.dur ? ` for ${al.dur}` : ''}`, rn: 'renamed the author' }[al.action]}` : `, couldn't ${{ w: 'warn', t: 'time out', k: 'kick', b: 'ban', rn: 'rename' }[al.action]} the author (check my permissions/role position)`;
    } else if (deleted) await dm(`🛡️ Your message in **${guild.name}** was removed: an antivirus flags ${repo ? `a file in the ${repo.host} repo it links (${repo.label})` : `a file attached to it (${file})`}. Staff will take a look.`);
    // A public warning where the link was posted, so anyone who saw it knows; mentions only the author.
    applied = applied.join(L.and);
    // The scan can finish long after the link was posted (VirusTotal's queue), so say which message and when: "I wasn't even online".
    const at = Math.floor((message.createdAt?.getTime() ?? Date.now()) / 1000);
    const earlier = L.earlier(repo?.host, repo ? `<${repo.link}>` : file, `<t:${at}:R> (<t:${at}:f>)`);
    const warned = await client.channels.send(message.channelId, { content: `${L[bad ? 'bad' : 'sus'](`<@${member.id}>`, repo?.host)}${earlier}${applied ? L.safety(applied) : ''}`, allowedMentions: { users: [member.id] } })
      .catch((e) => console.error(`repo scan warning: ${e.message}`));
    const link = deleted ? warned?.id && `${jump.replace(/\/[^/]+$/, '')}/${warned.id}` : jump; // deleted: the public warning instead
    const flagged = r.files.filter((f) => f.malicious).slice(0, 3).map((f) => `\`${f.path.replace(/`/g, "'")}\`: ${flaggedHow(f)} ${vtLink(f)}`).join('\n');
    await alert(ping(`🧪 **Malguard (${repo ? 'repo' : 'attachment'}):** <@${member.id}> posted ${repo ? `<${repo.link}>` : file} in <#${message.channelId}> at <t:${Math.floor((message.createdAt?.getTime() ?? Date.now()) / 1000)}:f>${link ? ` (${link})` : ''}: **${r.level}**. I ${done}.\n${coverage(r)}\nFlagged:\n${flagged}`, r.level));
    if (bad) return; // message is gone: no point checking its other links or files
  }
}
