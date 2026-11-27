// Malicious GitHub repos: when a community turns it on (Settings › Moderation), the executables and script files in every
// GitHub repo a member links (its default branch and its latest release's downloads) are checked on VirusTotal: looked up
// by SHA-256, and uploaded if VirusTotal has never seen them. "malicious" (MALICIOUS_AT+ engines flag a file): message
// deleted and the author punished (by default timed out for 24 hours); "dangerous" (any engine flags a file): message deleted
// (and punished, if a script is set). Staff are alerted either way and can go further. Staff are never checked.
import { PermissionFlags } from '@fluxerjs/core';
import { createHash } from 'node:crypto';
import { readJson, writeJson } from './store.js';
import { logAction, nickFrom, parseActionAliases, parseDuration, PURGE_MS, resolveAlias, warnMember } from './bot.js';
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
const MAX_FILES = 10; // per repo: each file costs 1-3 VirusTotal requests, and the free API allows 4 a minute
const MAX_BYTES = 100e6, DIRECT_UPLOAD = 32e6; // VirusTotal: up to 32 MB uploads directly, bigger needs an upload URL
// Checked first to last: executables, Windows scripts, then other scripts (common in normal repos, so they come last).
const KINDS = [/\.(exe|msi|scr)$/i, /\.(bat|cmd|ps1|psm1|vbs|vbe|wsf|hta|jse)$/i, /\.(js|mjs|cjs|sh|py)$/i];
const kind = (name) => KINDS.findIndex((re) => re.test(name));

// github.com/<owner>/<repo>; owners that are GitHub's own pages aren't repos.
const NOT_OWNERS = new Set(['orgs', 'topics', 'sponsors', 'settings', 'marketplace', 'features', 'login', 'about', 'explore', 'collections', 'trending', 'search', 'apps', 'notifications', 'pricing', 'enterprise', 'readme', 'site', 'security', 'customer-stories', 'events', 'team', 'join', 'users']);
/** The GitHub repos linked in `text`: ["owner/repo"], lower-case, unique. */
export function repoLinks(text) {
  const out = new Set();
  for (const [, owner, repo] of String(text ?? '').matchAll(/(?<![\w.-])(?:https?:\/\/)?(?:www\.)?github\.com\/([\w-]{1,39})\/([\w.-]{1,100})/giu)) {
    if (!NOT_OWNERS.has(owner.toLowerCase())) out.add(`${owner}/${repo.replace(/\.git$/i, '').replace(/[.,!?)]+$/, '')}`.toLowerCase());
  }
  return [...out].slice(0, MAX_PER_MESSAGE);
}

// Results and the VirusTotal quota used, kept across restarts: { repo: { at, level, files, skipped }, _quota }. Only the verdict: none of the repo's files.
export const SCAN_FILE = process.env.ONYX_REPOSCAN_FILE ?? new URL('./reposcan.json', import.meta.url);
const saved = readJson(SCAN_FILE);
export const cache = new Map(Object.entries(saved).filter(([, v]) => Array.isArray(v?.files))); // older (scanrepo) verdicts are dropped
export const fileCache = new Map(Object.entries(saved._files ?? {})); // sha256 -> { at, stats }: finished analyses only
export const whitelist = saved._whitelist ?? {}; // guildId -> ["owner/repo"]: %gh whitelist, skipped by the repo scan
const save = () => writeJson(SCAN_FILE, { ...Object.fromEntries(cache), _quota: vtQuota, _files: Object.fromEntries(fileCache), _whitelist: whitelist });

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
export const scanner = { run: realScan, version: realVersion, fetch: (...a) => fetch(...a), gap: 15e3, poll: 60e3 };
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

/** One file's VirusTotal stats ({ malicious, suspicious, ... }), uploading it if VirusTotal doesn't know it; null if still queued there. */
async function vtFile(key, buf, name) {
  const sha256 = createHash('sha256').update(buf).digest('hex');
  const mem = fileCache.get(sha256);
  if (mem && Date.now() - mem.at < KEEP_MS) return { sha256, stats: mem.stats }; // the same file, seen lately (a fork, a repost)
  const got = await vtFileUncached(key, buf, name, sha256);
  if (got.stats) { fileCache.set(sha256, { at: Date.now(), stats: got.stats }); save(); }
  return got;
}
async function vtFileUncached(key, buf, name, sha256) {
  const known = await vt(key, `/files/${sha256}`);
  if (known?.data?.attributes?.last_analysis_stats) return { sha256, stats: known.data.attributes.last_analysis_stats };
  const form = new FormData();
  form.append('file', new Blob([buf]), name);
  const url = buf.length > DIRECT_UPLOAD ? (await vt(key, '/files/upload_url')).data : '/files';
  const { data: { id } } = await vt(key, url, { method: 'POST', body: form });
  for (let i = 0; i < POLLS; i++) {
    await sleep(i ? scanner.poll : scanner.poll * 2);
    const a = await vt(key, `/analyses/${id}`);
    if (a?.data?.attributes?.status === 'completed') return { sha256, stats: a.data.attributes.stats };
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
  const pick = all.filter((f) => f.size <= MAX_BYTES).slice(0, MAX_FILES);
  const files = [], keys = parseKeys(virustotalKey);
  let tried = 0, failed = 0; // failed: couldn't be downloaded from GitHub
  for (const f of pick) {
    const key = pickKey(keys, FILE_COST); // one key per file: its lookup, upload and polls
    if (!key) { console.error(`repo scan ${repo}: VirusTotal quota nearly used up, ${pick.length - tried} file(s) not checked`); break; }
    tried++;
    const buf = await gh(f.url, null, true);
    if (!buf) { failed++; continue; }
    const { sha256, stats } = await vtFile(key, buf, f.name);
    files.push({ path: f.path, sha256, malicious: stats?.malicious ?? 0, suspicious: stats?.suspicious ?? 0, ...(stats ? {} : { pending: true }) });
  }
  files.sort((a, b) => b.malicious - a.malicious || b.suspicious - a.suspicious);
  const worst = files[0]?.malicious ?? 0;
  const stats = { stars: info.stargazers_count, forks: info.forks_count, created: info.created_at, pushed: info.pushed_at, release: rel?.tag_name ?? null, desc: info.description ?? '' };
  return { level: worst >= MALICIOUS_AT ? 'malicious' : worst > 0 ? 'dangerous' : 'clean', files, skipped: all.length - tried, ...(failed ? { failed } : {}), stats, ...(tried < pick.length ? { partial: true } : {}) };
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
/** Scan one repo at a time (the VirusTotal rate limit is shared); reuses a result for CACHE_MS unless `force`. */
async function scan(repo, keys, force = false) {
  const hit = cache.get(repo), now = Date.now();
  if (!force && hit && now - hit.at < KEEP_MS) {
    if (now - (hit.checked ?? hit.at) < CACHE_MS) return hit;
    const v = await scanner.version(repo, keys.githubToken).catch(() => null); // can't tell: scan it again
    if (v && hit.stats && v.pushed === hit.stats.pushed && v.release === hit.stats.release) { hit.checked = now; save(); return hit; } // unchanged
  }
  if (queued >= MAX_QUEUE) return Promise.reject(new Error('too many scans waiting'));
  queued++;
  const p = queue.then(() => scanner.run(repo, keys)).finally(() => queued--);
  queue = p.catch(() => {});
  return p.then((r) => (r.partial ? r : remember(repo, r))); // cut short by the quota: checked again next time
}

const isStaff = (guild, m) => guild.ownerId === m.id || ['Administrator', 'ManageGuild', 'ModerateMembers'].some((p) => m.permissions.has(PermissionFlags[p]));
const vtLink = (f) => `<https://www.virustotal.com/gui/file/${f.sha256}>`;

const ts = (iso) => (iso ? `<t:${Math.floor(Date.parse(iso) / 1000)}:D>` : '?');
/** "owner/repo" from github.com/owner/repo or owner/repo, lower-case; or null. */
const repoArg = (text) => repoLinks(text)[0] ?? (/^[\w-]{1,39}\/[\w.-]{1,100}$/.test(text) ? text.replace(/\.git$/i, '').toLowerCase() : null);
const isWhitelisted = (guildId, repo) => (whitelist[guildId] ?? []).includes(repo);

/** %gh whitelist [repo]: adds the repo to (or removes it from) this community's whitelist, or lists it. Returns { text }. */
export function ghWhitelistCommand(args, guildId, PREFIX) {
  const list = whitelist[guildId] ?? [];
  if (!args.length) return { text: list.length ? `✅ **Whitelisted repos** (the repo scan skips them):\n${list.map((r) => `<https://github.com/${r}>`).join('\n')}`.slice(0, 2000) : `No whitelisted repos. Add one with \`${PREFIX}gh whitelist <github.com/owner/repo>\`.` };
  const repo = repoArg(args.join(' '));
  if (!repo) return { error: `Usage: \`${PREFIX}gh whitelist [github.com/owner/repo]\`` };
  const on = !list.includes(repo);
  whitelist[guildId] = on ? [...list, repo] : list.filter((r) => r !== repo);
  if (!whitelist[guildId].length) delete whitelist[guildId];
  save();
  return { text: on ? `✅ Whitelisted <https://github.com/${repo}>: the repo scan won't check links to it. Run the same command again to undo.` : `🗑️ Removed <https://github.com/${repo}> from the whitelist.` };
}

/** %gh check <repo> [-f|--force]: scans one repo (github.com/owner/repo or owner/repo) and returns { text } with its stats and VirusTotal hits, or { error }. */
export async function ghCheckCommand(args, opts, PREFIX, guildId) {
  const force = args.some((a) => /^(-f|--force)$/i.test(a));
  const repo = repoArg(args.filter((a) => !/^(-f|--force)$/i.test(a)).join(' '));
  if (!repo) return { error: `Usage: \`${PREFIX}gh check <github.com/owner/repo> [-f]\`` };
  if (!opts.virustotalKey) return { error: '❌ No VirusTotal API key set (web UI › Settings › Moderation).' };
  let r;
  try { r = await scan(repo, { githubToken: opts.githubToken, virustotalKey: opts.virustotalKey }, force); } catch (e) { return { error: `❌ Couldn't scan github.com/${repo}: ${e.message}` }; }
  const s = r.stats;
  const none = !r.files.length && r.skipped + (r.failed ?? 0) > 0; // nothing checked: no verdict, not "clean"
  const head = `🧪 **<https://github.com/${repo}>**: **${none ? 'not checked' : r.level}**${r.partial && !none ? ' (incomplete)' : ''}`
    + (s ? `\n⭐ ${s.stars} · 🍴 ${s.forks} · created ${ts(s.created)} · last push ${ts(s.pushed)} · latest release ${s.release ? `\`${s.release.replace(/`/g, "'")}\`` : 'none'}${s.desc ? `\n> ${s.desc.replace(/\s+/g, ' ').slice(0, 200)}` : ''}` : '');
  const hits = r.files.filter((f) => f.malicious || f.suspicious);
  const lines = hits.slice(0, 10).map((f) => `\`${f.path.replace(/`/g, "'")}\`: ${f.malicious} malicious, ${f.suspicious} suspicious ${vtLink(f)}`);
  const pending = r.files.filter((f) => f.pending).length;
  const body = `\n${coverage(r)}${pending ? ` ${pending} still being analysed.` : ''}`
    + (hits.length ? `\nHits:\n${lines.join('\n')}${hits.length > 10 ? `\n…and ${hits.length - 10} more` : ''}` : r.files.length ? '\nNo engine flags any of them.' : '');
  const wl = isWhitelisted(guildId, repo) ? '\n✅ Whitelisted here: the repo scan skips it.' : '';
  return { text: (head + body + wl).slice(0, 2000) };
}

/** How much of a repo was checked: all, only some (and why), or none (an error). */
export function coverage(r) {
  const checked = r.files.length, failed = r.failed ?? 0, total = checked + r.skipped + failed;
  if (!total) return 'No executable or script files to check.';
  const why = [r.partial && 'the VirusTotal quota ran out', failed && `${failed} couldn't be downloaded from GitHub`,
    r.skipped && !r.partial && 'the rest are over 100 MB or past the 10-file limit'].filter(Boolean).join('; ');
  if (!checked) return `❌ The scan failed: none of the ${total} executable/script file(s) could be checked${why ? ` (${why})` : ''}. Try again later with \`-f\`.`;
  if (checked < total) return `⚠️ Only ${checked} of ${total} executable/script file(s) were checked${why ? ` (${why})` : ''}, so this isn't the full picture.`;
  return `VirusTotal checked all ${checked} executable/script file(s).`;
}

/** Run a punishment step (from resolveAlias) on the author; DMs them. Returns whether it worked. */
async function punish({ action, dur, nick }, { guild, member, client, reason, dm, opts }) {
  const by = client.user?.id;
  if (action === 'rn') return member.edit({ nick: nickFrom(nick, member) || null, reason: `Repo scan: ${reason}`.slice(0, 500) }).then(() => true, () => false);
  if (action === 'w') return warnMember({ guild, target: member, targetId: member.id, reason, by, dm, autoActions: opts.autoActions }).then(() => true, () => false);
  if (action === 't') {
    const ok = await member.timeout(parseDuration(dur), `Repo scan: ${reason}`).then(() => true, () => false);
    if (ok) logAction(guild.id, member.id, { action: 't', dur, reason, by }), await dm(`🔇 You were timed out in **${guild.name}** for ${dur}: ${reason}.`);
    return ok;
  }
  const ban = action === 'b', names = namesOf(member); // before: the library forgets a kicked/banned user
  await dm(`${ban ? '🔨 You were banned from' : '👢 You were kicked from'} **${guild.name}**: ${reason}.`); // first, while we share a server
  const ok = await (ban ? guild.ban(member.id, { reason: `Repo scan: ${reason}`.slice(0, 500), deleteMessageSeconds: PURGE_MS / 1000 }) : member.kick(`Repo scan: ${reason}`.slice(0, 500))).then(() => true, () => false);
  if (ok) logAction(guild.id, member.id, { action, reason, by, names });
  return ok;
}

/** Check a message's GitHub repo links (opts: the community's settings). Runs in the background; never throws. */
export async function checkRepos(message, opts = {}) {
  if (opts.repoScan !== true || !opts.virustotalKey || !message.guild || message.author.bot) return;
  const repos = repoLinks(message.content).filter((r) => !isWhitelisted(message.guild.id, r));
  if (!repos.length) return;
  const guild = message.guild, client = message.client;
  const member = message.member ?? (await guild.members.resolve(message.author.id).catch(() => null));
  if (!member || isStaff(guild, member)) return;
  const alert = (text) => opts.repoScanAlert && client.channels.send(opts.repoScanAlert, text).catch((e) => console.error(`repo scan alert: ${e.message}`));
  // Malicious: `repoScanPing` (a role ID, Settings › Moderation) is mentioned, and only it.
  const ping = (content, level) => (level === 'malicious' && opts.repoScanPing ? { content: `<@&${opts.repoScanPing}> ${content}`, allowedMentions: { roles: [opts.repoScanPing] } } : { content, allowedMentions: { parse: [] } });
  for (const repo of repos) {
    let r;
    try { r = await scan(repo, { githubToken: opts.githubToken, virustotalKey: opts.virustotalKey }); } catch (e) { console.error(`repo scan ${repo}: ${e.message}`); continue; }
    if (r.level !== 'malicious' && r.level !== 'dangerous') continue;
    const worst = r.files[0];
    const detail = `github.com/${repo}: ${worst.path} flagged by ${worst.malicious} VirusTotal engines`;
    const deleted = await message.delete().then(() => true, () => false);
    let done = deleted ? 'deleted the message' : "couldn't delete the message", applied = deleted ? ['your message was removed'] : [];
    const dm = (t) => member.user.createDM().then((c) => c.send(t)).catch(() => {});
    const script = punishScript(opts, r.level), al = script && resolveAlias(script.split(' = ')[0], guild.id, member.id, script);
    if (al) {
      const reason = `${al.reason.startsWith('No reason provided') ? `${r.level === 'malicious' ? 'Malicious' : 'Dangerous'} GitHub repo` : al.reason} (${detail})`;
      const ok = await punish(al, { guild, member, client, reason, dm, opts });
      if (ok && al.violation) addViolation(al.violation.key, al.violation.at, al.violation.expires, al.action === 'k' || al.action === 'b'); // counts towards its escalation
      const what = { w: 'warned', t: `timed out for ${al.dur}`, k: 'kicked', b: 'banned', rn: 'renamed' }[al.action];
      if (ok) applied.unshift(`you have been ${what}`);
      done += ok ? `, ${{ w: 'warned the author', t: `timed the author out for ${al.dur}`, k: 'kicked the author', b: 'banned the author', rn: 'renamed the author' }[al.action]}` : `, couldn't ${{ w: 'warn', t: 'time out', k: 'kick', b: 'ban', rn: 'rename' }[al.action]} the author (check my permissions/role position)`;
    } else if (deleted) await dm(`🛡️ Your message in **${guild.name}** was removed: VirusTotal flags a file in the GitHub repo it links (github.com/${repo}). Staff will take a look.`);
    // A public warning where the link was posted, so anyone who saw it knows; mentions only the author.
    applied = applied.join(' and ');
    // The scan can finish long after the link was posted (VirusTotal's queue), so say which message and when: "I wasn't even online".
    const at = Math.floor((message.createdAt?.getTime() ?? Date.now()) / 1000);
    const earlier = `\nThis is about the link to <https://github.com/${repo}> you posted <t:${at}:R> (<t:${at}:f>). Links are checked for malware after they're posted, which can take a while, so this can happen when you're not online.`;
    await client.channels.send(message.channelId, { content: `${r.level === 'malicious' ? `# ❌ <@${member.id}>, the GitHub link you posted earlier had malware.\n## Don't download or run anything from it.` : `# ⚠️ <@${member.id}>, a file in the GitHub link you posted earlier was flagged by an antivirus.\n## It may be a false alarm, but be careful downloading or running anything from it.`}${earlier}${applied ? ` For the community's safety, ${applied}.` : ''}`, allowedMentions: { users: [member.id] } })
      .catch((e) => console.error(`repo scan warning: ${e.message}`));
    const flagged = r.files.filter((f) => f.malicious).slice(0, 3).map((f) => `\`${f.path.replace(/`/g, "'")}\`: ${f.malicious} engines ${vtLink(f)}`).join('\n');
    await alert(ping(`🧪 **Repo scan:** <@${member.id}> posted <https://github.com/${repo}> in <#${message.channelId}> at <t:${Math.floor((message.createdAt?.getTime() ?? Date.now()) / 1000)}:f>: **${r.level}**. I ${done}.\n${coverage(r)}\nFlagged:\n${flagged}`, r.level));
    return; // message is gone: no point checking its other links
  }
}
