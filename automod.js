// AutoMod, modelled on Discord's: keyword rules (wildcard keywords, regex, allow list) and mention spam rules,
// with block / alert / timeout actions (plus warn / kick / ban, which Discord lacks) and exempt roles/channels.
// Discord's ML spam and preset word lists can't be copied.
import { PermissionFlags } from '@fluxerjs/core';
import { randomBytes, randomInt } from 'node:crypto';
import { readJson, writeJson } from './store.js';
import { banOptions, logAction, nickFrom, parseActionAliases, parseDuration, PURGE_MS, resolveAlias, warnMember } from './bot.js';
import { addViolation } from './violations.js';
import { purge } from './purge.js';
import { namesOf } from './notify.js';
import { ticketOwner } from './tickets.js';
import { parseHosts } from './reposcan.js';

/** `{git}` in a rule's regex: GitHub or one of Malguard's Git instances (the repoScanHosts setting), e.g. (?!{git}/[\w-]+/[\w.-]+) lets repo links through. */
export const expandRegex = (r, opts = {}) => r.replaceAll('{git}', `(?:${['github.com', ...parseHosts(opts.repoScanHosts)].map((h) => h.replaceAll('.', '\\.')).join('|')})`);

// Per community: { guildId: [{ id, name, enabled, type: 'keyword'|'mention_spam'|'member_name'|'attachment', keywords, regex, allow, mentionLimit,
//    blockTypes, allowTypes, fakeImages, skipPastes, block, blockMessage, alertChannel, timeout, warn, kick, ban, alias, exemptRoles, exemptChannels, newerThan }] }
// `newerThan` (a duration, or ''): the rule only applies to accounts created less than that long ago.
// An attachment rule matches a file whose extension (or whole name, for an entry with a dot) is in blockTypes, or not in allowTypes when that's set (so a file with
// no extension fails it), or, with fakeImages, an image file whose first bytes aren't any image format (a renamed file).
export const AUTOMOD_FILE = process.env.ONYX_AUTOMOD_FILE ?? new URL('./automod.json', import.meta.url);
const loadAll = () => readJson(AUTOMOD_FILE);
export const loadRules = (guildId) => loadAll()[guildId] ?? [];
export const saveRules = (guildId, r) => writeJson(AUTOMOD_FILE, { ...loadAll(), [guildId]: r }, 2);

const MAX_TIMEOUT = 2419200e3; // 4 weeks, Discord's limit
// `alias` is an alias name, or alias syntax written in the rule ("kick Unsolicited advertising; ban"), counted per rule.
const isInline = (alias) => /^(warn|timeout|mute|kick|ban|rename)(\s|;|$)/i.test(alias);
const inlineAlias = (rule) => [`@${rule.id}`, `@${rule.id} = ${rule.alias}`]; // [name, alias text]
const list = (s) => String(s ?? '').split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
const ids = (s) => String(s ?? '').match(/\d{15,}/g) ?? [];

/**
 * Discord keyword semantics (case-insensitive): "cat" whole word/phrase, "cat*" start of a word, "*cat" end of a word,
 * "*cat*" anywhere. Returns a RegExp matching it.
 */
export function keywordRegex(kw) {
  const pre = kw.startsWith('*'), suf = kw.endsWith('*') && kw.length > 1;
  const body = kw.slice(pre ? 1 : 0, suf ? -1 : undefined).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`${pre ? '' : '(?<!\\S)'}${body}${suf ? '' : '(?!\\S)'}`, 'giu');
}

/** Form fields -> { rule } or { error }. Applies Discord's limits. */
export function parseRule(f, id) {
  const type = ['mention_spam', 'member_name', 'attachment'].includes(f.type) ? f.type : 'keyword';
  const exts = (s) => [...new Set(list(String(s ?? '').replace(/\s+/g, ',')).map((x) => x.toLowerCase().replace(/^\*?\./, '')))];
  const keywords = list(f.keywords), regex = String(f.regex ?? '').split('\n').map((x) => x.trim()).filter(Boolean), allow = list(f.allow);
  const rule = {
    id, name: String(f.name ?? '').trim().slice(0, 100) || 'Unnamed rule', enabled: f.enabled === 'on', type,
    keywords, regex, allow, mentionLimit: Number(f.mentionLimit) || 0,
    blockTypes: exts(f.blockTypes), allowTypes: exts(f.allowTypes), fakeImages: f.fakeImages === 'on', skipPastes: f.skipPastes === 'on',
    block: f.block === 'on' && type !== 'member_name', blockMessage: String(f.blockMessage ?? '').trim().slice(0, 150),
    alertChannel: ids(f.alertChannel)[0] ?? '', timeout: String(f.timeout ?? '').trim().toLowerCase(),
    warn: f.warn === 'on', kick: f.kick === 'on', ban: f.ban === 'on', alias: String(f.alias ?? '').trim(),
    exemptRoles: ids(f.exemptRoles), exemptChannels: ids(f.exemptChannels), newerThan: String(f.newerThan ?? '').trim().toLowerCase(),
  };
  if (rule.newerThan && !parseDuration(rule.newerThan)) return { error: 'Account age must be a duration, e.g. 1d, 7d or 4w.' };
  if (type === 'attachment') {
    if (!rule.blockTypes.length && !rule.allowTypes.length && !rule.fakeImages) return { error: 'This rule needs file types to block, file types to allow, or the renamed image check.' };
    if (rule.blockTypes.some((x) => !/^[\w-][\w.-]{0,99}$/.test(x)) || rule.allowTypes.some((x) => !/^[a-z0-9_-]{1,20}$/.test(x)) || rule.blockTypes.length + rule.allowTypes.length > 500) return { error: 'File types are extensions such as exe or .png (letters and digits, up to 20 each, 500 in all); file names to block, such as message.txt, can be up to 100.' };
  } else if (type !== 'mention_spam') {
    if (!keywords.length && !regex.length) return { error: 'This rule needs at least one word or pattern to look for.' };
    if (keywords.length > 1000 || keywords.some((k) => k.length > 60 || k === '*' || k === '**')) return { error: 'Up to 1000 keywords, each 1-60 characters.' };
    if (regex.length > 10 || regex.some((r) => r.length > 260)) return { error: 'Up to 10 regex patterns, each up to 260 characters.' };
    for (const r of regex) try { new RegExp(expandRegex(r), 'iu'); } catch (e) { return { error: `Bad regex ${r}: ${e.message}` }; }
    if (allow.length > 100 || allow.some((k) => k.length > 60)) return { error: 'Up to 100 allow-list entries, each up to 60 characters.' };
  } else if (!(rule.mentionLimit >= 1 && rule.mentionLimit <= 50)) return { error: 'Mention limit must be 1-50.' };
  const ms = rule.timeout && parseDuration(rule.timeout);
  if (rule.timeout && !(ms && ms <= MAX_TIMEOUT)) return { error: 'Timeout must be a duration up to 4 weeks, e.g. 60s, 10m, 1h, 1d.' };
  if (isInline(rule.alias)) {
    const bad = rule.alias.length > 500 || parseActionAliases(inlineAlias(rule)[1]).errors.length;
    if (bad) return { error: 'Bad alias action. Write an action, a reason, then any later steps, e.g. "timeout 10m Spamming; timeout 1d; ban; expires 30d" (up to 500 characters). The format is explained under Actions in the Documentation.' };
  } else if (/\s/.test(rule.alias) || rule.alias.length > 32) return { error: 'Alias or escalating action: type an alias name (from Settings › Aliases), or start with warn, timeout, kick, ban or rename, e.g. "warn Breaking the rules; kick; ban".' };
  else rule.alias = rule.alias.toLowerCase();
  if (!rule.block && !rule.alertChannel && !rule.timeout && !rule.warn && !rule.kick && !rule.ban && !rule.alias) return { error: 'Choose at least one thing to happen when something matches.' };
  if (rule.exemptRoles.length > 20 || rule.exemptChannels.length > 50) return { error: 'Up to 20 exempt roles and 50 exempt channels or categories.' };
  return { rule };
}

/**
 * The web UI's JSON editor: a rules array (as stored) -> { rules } or { error }. Each rule goes through parseRule,
 * so the JSON gets the same checks and defaults as the form; a missing id gets a new one.
 */
export function parseRulesJson(text) {
  let data;
  try { data = JSON.parse(text); } catch (e) { return { error: `Invalid JSON: ${e.message}` }; }
  if (!Array.isArray(data)) return { error: 'The JSON must be an array of rules: [ { ... }, { ... } ].' };
  const rules = [], seen = new Set();
  for (const [i, r] of data.entries()) {
    if (!r || typeof r !== 'object' || Array.isArray(r)) return { error: `Rule ${i + 1} must be an object.` };
    // Back to form fields: booleans -> "on", lists -> one per line.
    const f = Object.fromEntries(Object.entries(r).map(([k, v]) => [k, typeof v === 'boolean' ? (v ? 'on' : '') : Array.isArray(v) ? v.join('\n') : String(v ?? '')]));
    const id = typeof r.id === 'string' && /^[\w-]{1,32}$/.test(r.id) && !seen.has(r.id) ? r.id : randomBytes(6).toString('hex');
    seen.add(id);
    const { rule, error } = parseRule(f, id);
    if (error) return { error: `Rule ${i + 1} (${f.name || 'unnamed'}): ${error}` };
    rules.push(rule);
  }
  return { rules };
}

// Lookalike letters from other alphabets (Cyrillic, Greek, Armenian, small caps, IPA) -> Latin, pairs of [char, letter].
const LOOKALIKES = new Map(Array.from(
  'АaаaВbвbСcсcЕeеeЄeєeԐeԑeНhнhҺhһhІiіiЇiїiЈjјjКkкkМmмmОoоoРpрpԚqԛqЅsѕsТtтtХxхxУyуyҮyүyԜwԝwӀlӏlԀdԁdПnпnгr'
  + 'ΑaαaΒbβbΕeεeΖzΗhηnΙiιiΚkκkΜmΝnνvΟoοoΡpρpΤtτtΥyυuΧxχxωwγyϹcϲcϳj'
  + 'օoսuցgհhոnզqɑaɡgıiȷjɩiʋuɾrøoØođdĐdłlŁlħhŧt'
  + 'ᴀaʙbᴄcᴅdᴇeꜰfɢgʜhɪiᴊjᴋkʟlᴍmɴnᴏoᴘpʀrꜱsᴛtᴜuᴠvᴡwʏyᴢz',
).join('').match(/../gu).map((p) => [p[0], p[1]]));
// Regional indicators 🇦, negative circled 🅐 and negative squared 🅰 letters: blocks of 26 starting at A.
const LETTER_BLOCKS = [0x1f1e6, 0x1f150, 0x1f170];
/**
 * Undo character bypasses: compatibility forms (fullwidth, 𝐛𝐨𝐥𝐝, ⓒⓘⓡⓒⓛⓔⓓ), accents and zalgo, invisible characters,
 * and lookalike letters from other alphabets. Lowercased.
 */
export const foldText = (s) => Array.from(s.normalize('NFKD').replace(/[\p{M}\p{Cf}]/gu, ''), (ch) => {
  const cp = ch.codePointAt(0), block = LETTER_BLOCKS.find((b) => cp >= b && cp < b + 26);
  return block ? String.fromCharCode(97 + cp - block) : LOOKALIKES.get(ch) ?? ch;
}).join('').toLowerCase();

// Links with gaps in "://" ("https  ://x", "https : / / x", "https:// x") or a mangled scheme ("ttps://x", "hxxp://x",
// "htps://x") turned back into http(s)://, so link rules still see them.
const joinLinks = (s) => s.replace(/\b(?:h?(?:tt?|xx)p)(s?)[\s*_~|]*[:：][\s*_~|]*[/／][\s*_~|]*[/／]\s*(?=\S)/giu, 'http$1://');

/** What `rule` matched in `content` (text for the alert), or null. Also tries the text with character bypasses undone. */
export function matchRule(rule, content) {
  if (rule.type === 'mention_spam') {
    const n = new Set(content.match(/<@[!&]?\d+>/g)?.map((m) => m.replace('!', ''))).size;
    return n > rule.mentionLimit ? `${n} mentions (limit ${rule.mentionLimit})` : null;
  }
  const hit = matchText(rule, content);
  if (hit) return hit;
  const joined = rule.type === 'member_name' ? content : joinLinks(content);
  if (joined !== content) {
    const m = matchRule(rule, joined);
    if (m) return m.endsWith(' (disguised)') ? m : `${m} (disguised)`;
  }
  // Markdown markers put inside a word or link ("htt**ps://", "fit__girl"): also matched without them; keywords and the
  // allow list lose them too, except *, their wildcard. Not names: they have no markdown, and "crystal_ink" isn't "stalin".
  const unmark = (s) => s.replace(/[_~|]+/g, '');
  const plain = joinLinks(content.replace(/[*_~|]+/g, ''));
  if (rule.type !== 'member_name' && plain !== content) {
    const m = matchText({ ...rule, keywords: rule.keywords.map(unmark), allow: rule.allow.map(unmark) }, plain);
    if (m) return `${m} (disguised)`;
  }
  const folded = foldText(content), lower = content.toLowerCase();
  // Keywords and the allow list folded too ("göring" -> "goring"); regexes as written.
  const fr = { ...rule, keywords: rule.keywords.map(foldText), allow: rule.allow.map(foldText) };
  const f = folded === lower ? null : matchText(fr, folded);
  if (f) return `${f} (disguised)`;
  // Names only: a message has too many real words and numbers that these would turn into a match ("A55" -> "ass").
  if (rule.type !== 'member_name') return null;
  const bases = new Set([folded, unspace(folded), unspace(leet(folded, 'i')), unspace(leet(folded, 'l'))]);
  const cr = { ...fr, keywords: fr.keywords.map(canon), allow: fr.allow.map(canon) }; // i/l and u/v count as the same letter, on both sides
  const tried = new Set([lower, folded]), triedCanon = new Set();
  for (const b of bases) {
    // Stretched letters: "epsteiin" -> "epstein", "cooooomer" -> "coomer". The allow list is squeezed the same way, so it still applies.
    // Squeezed text skips the rule's regexes: squeezing defeats their own exceptions ("cock(?!atoo)" vs "cockato").
    for (const [i, sq] of [(x) => x, (x) => x.replace(/(\p{L})\1{2,}/gu, '$1$1'), (x) => x.replace(/(\p{L})\1+/gu, '$1')].entries()) {
      const t = sq(b), c = canon(t), re = i ? [] : fr.regex;
      const hit = (!tried.has(`${i}${t}`) && (tried.add(`${i}${t}`), matchText({ ...fr, regex: re, allow: [...fr.allow, ...fr.allow.map(sq)] }, t)))
        || (!triedCanon.has(`${i}${c}`) && (triedCanon.add(`${i}${c}`), matchText({ ...cr, regex: re, allow: [...cr.allow, ...cr.allow.map(sq)] }, c)));
      if (hit) return `${hit} (disguised)`;
    }
  }
  return null;
}

// Bypasses undone for name rules, on top of foldText. Digits and symbols used as letters ("3pst31n", "h!tler"); `one`: what 1 stands for.
const LEET = { 0: 'o', 3: 'e', 4: 'a', 5: 's', 7: 't', 8: 'b', 9: 'g', '@': 'a', $: 's', '!': 'i', '¡': 'i', '|': 'l', '€': 'e', '£': 'l' };
const leet = (s, one) => s.replace(/[0-9@$!¡|€£]/g, (ch) => (ch === '1' ? one : LEET[ch] ?? ch));
// Symbols put inside a word ("eps*tein"), and letters spaced out ("e p s t e i n", "h.i.t.l.e.r"). Words stay apart: "crystal_ink" isn't "stalin".
const unspace = (s) => s.replace(/[^\p{L}\p{N}\s._-]+/gu, '')
  .replace(/(?<![\p{L}\p{N}])[\p{L}\p{N}](?:[ \t._-]+[\p{L}\p{N}](?![\p{L}\p{N}]))+/gu, (m) => m.replace(/[ \t._-]+/g, ''));
const canon = (s) => s.replace(/l/g, 'i').replace(/v/g, 'u');

function matchText(rule, content) {
  const allowed = rule.allow.map(keywordRegex);
  // The word(s) around a match: allowed if any allow-list entry matches them (e.g. block *cat*, allow education).
  const isAllowed = (m) => {
    const end = m.index + m[0].length;
    const word = content.slice(0, m.index).match(/\S*$/)[0] + m[0] + content.slice(end).match(/^\S*/)[0];
    return allowed.some((a) => { a.lastIndex = 0; return a.test(word); });
  };
  // shortcut: regexes are JS (backtracking), not Discord's linear Rust regex; only web UI admins can add them.
  for (const re of [...rule.keywords.map(keywordRegex), ...rule.regex.map((r) => new RegExp(r, 'giu'))]) {
    for (const m of content.matchAll(re)) if (m[0] && !isAllowed(m)) return m[0];
  }
  return null;
}

// Image formats by their first bytes (a renamed file doesn't render). HEIF/AVIF: an "ftyp" box with an image brand.
const IMAGE_EXTS = new Set(['png', 'jpg', 'jpeg', 'jfif', 'gif', 'webp', 'bmp', 'avif', 'heic', 'heif', 'tif', 'tiff', 'ico']);
export const isImageBytes = (b) => {
  const at = (i, ...xs) => xs.every((x, j) => b[i + j] === (typeof x === 'string' ? x.charCodeAt(0) : x));
  return at(0, 0x89, 'P', 'N', 'G') || at(0, 0xff, 0xd8, 0xff) || at(0, 'G', 'I', 'F', '8') || (at(0, 'R', 'I', 'F', 'F') && at(8, 'W', 'E', 'B', 'P'))
    || at(0, 'B', 'M') || at(0, 'I', 'I', 0x2a, 0) || at(0, 'M', 'M', 0, 0x2a) || at(0, 0, 0, 1, 0)
    || (at(4, 'f', 't', 'y', 'p') && /^(avif|avis|heic|heix|hevc|hevx|heim|heis|mif1|msf1)$/.test(String.fromCharCode(...b.slice(8, 12))));
};
/** The first bytes of a file, or null if it can't be read (then it isn't judged: no false alarms on a network error). */
const head = async (url) => {
  try {
    const r = await fetch(url, { headers: { Range: 'bytes=0-31' }, signal: AbortSignal.timeout(8000) });
    if (!r.ok || !r.body) return null;
    const reader = r.body.getReader(), { value } = await reader.read(); // one chunk, even if the server ignores Range
    reader.cancel().catch(() => {});
    return value ? value.slice(0, 32) : null;
  } catch { return null; }
};
export const extOf = (name) => String(name ?? '').match(/[^.]\.([^.\s]+)$/)?.[1]?.toLowerCase() ?? '';
/** What an attachment rule matched in `files` (the message's attachments), or null. `read`: url -> first bytes, for tests. */
export async function matchFiles(rule, files, read = head) {
  for (const a of files) {
    const name = a.filename ?? 'file', ext = extOf(name);
    if (rule.blockTypes?.includes(ext)) return `${name} (blocked file type)`;
    if (rule.blockTypes?.includes(name.toLowerCase())) return `${name} (blocked file name)`;
    if (rule.allowTypes?.length && !rule.allowTypes.includes(ext)) return `${name} (${ext ? 'file type not allowed' : 'no file extension'})`;
    if (rule.fakeImages && IMAGE_EXTS.has(ext) && (a.url || a.proxyUrl)) {
      const b = await read(a.url || a.proxyUrl);
      if (b?.length && !isImageBytes(b)) return `${name} (not really an image)`;
    }
  }
  return null;
}

// Fluxer links: channel/message links (group 1: community ID) and invites (group 2: code).
const FLUXER_LINK = /(?:https?:\/\/)?(?:(?:[\w-]+\.)*fluxer\.(?:app|com)\/channels\/(\d{15,})(?:\/\d{15,}){0,2}|(?:(?:[\w-]+\.)*fluxer\.(?:app|com)\/invite|fluxer\.gg)\/([\w-]+))(?![\w/-])/giu;
// invite code -> community ID. shortcut: kept until restart and unbounded; fine for the few codes a server's members post.
const inviteGuild = new Map();
const inviteOf = async (guild, code) => {
  if (!inviteGuild.has(code)) {
    const id = await guild.fetchInvite(code).then((i) => i.guildSnapshot?.id ?? null, (e) => (e?.statusCode === 404 ? null : undefined));
    if (id === undefined) return null; // lookup failed (network, rate limit): treat as another server's, don't cache
    inviteGuild.set(code, id);
  }
  return inviteGuild.get(code);
};
/** `content` with Fluxer links to `guild` (its channels, messages and invites) removed, so AutoMod rules ignore them. */
export async function stripOwnLinks(content, guild) {
  const links = [...content.matchAll(FLUXER_LINK)];
  const own = await Promise.all(links.map(([, gid, code]) => (gid ? gid === guild.id : inviteOf(guild, code).then((id) => id === guild.id))));
  let out = content;
  for (let i = links.length - 1; i >= 0; i--) if (own[i]) out = out.slice(0, links[i].index) + ' ' + out.slice(links[i].index + links[i][0].length);
  return out;
}

/** Run AutoMod on a guild message. Returns true if the message was blocked (so it isn't handled as a command). */
export async function runAutomod(message, opts = {}) {
  if (!message.content && !message.attachments?.size) return false;
  const member = message.member ?? (await message.guild.members.resolve(message.author.id).catch(() => null));
  return enforce({ guild: message.guild, member, client: message.client, message, content: message.content ?? '', opts });
}

/** A member's username, display name and nickname, one per line (a line break separates words, like a space). */
export const memberNames = (m) => [...new Set([m.user?.username, m.user?.globalName, m.nick].filter(Boolean))].join('\n');
/**
 * Returns namesChanged(old, member): did the names change since last seen? Needed because the library's `old` member
 * shares the cached User, already patched, so an account username/display name change looks unchanged in it.
 */
export function nameTracker() {
  const seen = new Map(), seeded = new Set(); // guildId:memberId -> names; guilds whose cached members were recorded
  return (old, m) => {
    const g = m.guild, k = `${g.id}:${m.id}`;
    if (!seeded.has(g.id)) { seeded.add(g.id); for (const x of g.members?.values?.() ?? []) if (x.id !== m.id) seen.set(`${g.id}:${x.id}`, memberNames(x)); }
    const now = memberNames(m), was = seen.has(k) ? seen.get(k) : old && memberNames(old);
    seen.set(k, now);
    return was !== now;
  };
}

/**
 * "Check everyone now": AutoMod's member name rules on every member of `guild`, one at a time. `progress` ({ done, matched })
 * is updated as it goes. Returns it.
 */
export async function checkAllNames(guild, client, opts, progress = { done: 0, matched: 0 }) {
  for (let after; ;) {
    const page = await guild.members.fetch({ limit: 1000, after });
    for (const m of page) {
      // No pause needed: the rate limit gate (ratelimit.js) spaces requests and waits out any 429.
      if (!m.user?.bot && (await checkName(m, client, opts).catch((e) => (console.error(e), 0)))) progress.matched++;
      progress.done++;
      progress.last = Date.now();
    }
    if (page.length < 1000) return progress;
    after = page.at(-1).id;
  }
}

// A bad name gets a random AdjectiveAnimal nickname (like Fluxer's guest names) instead of a kick or ban.
const ADJ = ['brave', 'calm', 'clever', 'cosy', 'eager', 'fuzzy', 'gentle', 'happy', 'jolly', 'kind', 'lucky', 'mellow', 'nimble', 'proud', 'quiet', 'rapid', 'shiny', 'sleepy', 'sunny', 'swift', 'tidy', 'witty', 'zesty', 'bold'];
const ANIMALS = ['badger', 'beaver', 'bison', 'dolphin', 'falcon', 'ferret', 'gecko', 'heron', 'koala', 'lemur', 'lynx', 'marmot', 'moose', 'otter', 'owl', 'panda', 'puffin', 'quokka', 'raven', 'seal', 'sloth', 'tapir', 'walrus', 'wombat'];
const cap = (w) => w[0].toUpperCase() + w.slice(1);
export const randomName = () => cap(ADJ[randomInt(ADJ.length)]) + cap(ANIMALS[randomInt(ANIMALS.length)]); // e.g. CleverOtter
// guildId:memberId -> the nickname we gave them. shortcut: in memory, so after a restart a flagged member's next name change re-renames them once.
const renamed = new Map();

/** Run AutoMod's member name rules on a member who joined or changed a name. Returns how many rules matched. */
export async function checkName(member, client, opts = {}) {
  if (member.nick && renamed.get(`${member.guild.id}:${member.id}`) === member.nick) return 0; // the update from our own rename
  // A nickname is all the server shows, so a clean one (ours, or a normal one staff give) hides a bad username or display name.
  return enforce({ guild: member.guild, member, client, content: member.nick || memberNames(member), opts });
}

const accountCreated = (id) => Number((BigInt(id) >> 22n) + 1420070400000n); // Fluxer snowflake epoch

/** Message rules when `message` is given (returns whether it was blocked), otherwise member name rules on `content` (the names; returns how many rules matched). */
async function enforce({ guild, member, client, message, content, opts }) {
  const rules = loadRules(guild.id).filter((r) => r.enabled && (r.type === 'member_name') === !message);
  const files = [...(message?.attachments?.values?.() ?? [])];
  if (!rules.length || (!content && !files.length)) return false;
  if (!member || guild.ownerId === member.id) return false;
  if (message && opts.automodIgnoreTickets !== false && ticketOwner(message.channelId)) return false; // on unless turned off
  // Like Discord: Manage Server / Administrator are always exempt.
  if (member.permissions.has(PermissionFlags.ManageGuild) || member.permissions.has(PermissionFlags.Administrator)) return false;
  if (message && opts.ownLinks !== false) content = await stripOwnLinks(content, guild); // on unless turned off
  const roles = member.roles.roleIds;
  // The channel and what it's in (a thread's channel, a category): an exempt category covers every channel in it.
  const where = [];
  for (let id = message?.channelId; id && where.length < 3; id = guild.channels?.get?.(id)?.parentId) where.push(id);
  const names = namesOf(member); // now: after a kick or ban the library drops the user, and these come back empty
  let blocked = false, hits = 0, nick; // nick: for name rules, the random nickname given (false if that failed)
  let gone = false; // kicked or banned (also by an automatic action after a warning): nothing more to do to them
  for (const rule of rules) {
    if (where.some((id) => rule.exemptChannels.includes(id)) || rule.exemptRoles.some((r) => roles.includes(r))) continue;
    if (rule.newerThan && Date.now() - accountCreated(member.id) >= parseDuration(rule.newerThan)) continue;
    if (message?.paste && (rule.skipPastes || rule.type === 'mention_spam')) continue; // a paste's text (pastes.js): mentions in it ping nobody
    const hit = rule.type === 'attachment' ? await matchFiles(rule, files) : content && matchRule({ ...rule, regex: rule.regex?.map((r) => expandRegex(r, opts)) ?? [] }, content);
    if (!hit) continue;
    hits++;
    const done = [];
    if (!message && nick === undefined && !rule.ban && !rule.kick) { // Kick or Ban ticked on a name rule: that instead of a rename
      const n = randomName(), key = `${guild.id}:${member.id}`;
      renamed.set(key, n); // before the edit: its member update event can arrive before the reply
      nick = await member.edit({ nick: n }).then(() => n, () => (renamed.delete(key), false));
      if (nick) {
        await member.user.createDM().then((c) => c.send(`🏷️ Your name isn't allowed in **${guild.name}** (${rule.blockMessage || `AutoMod: ${rule.name}`}), so I changed your nickname there to **${nick}**. Please change your username or display name. Attempting to bypass the filter will get you banned.`)).catch(() => {});
      }
    }
    if (nick) done.push(`renamed to ${nick}`);
    else if (nick === false) done.push("couldn't rename (check my Manage Nicknames permission/role position)");
    if (message && rule.block && !blocked) {
      blocked = await message.delete().then(() => true, () => false);
      done.push(blocked ? 'blocked the message' : "couldn't delete the message");
      if (blocked) {
        const why = rule.blockMessage || 'it contains content this server does not allow';
        await member.user.createDM().then((dm) => dm.send(`🛡️ Your message in **${guild.name}** was blocked by AutoMod: ${why}`)).catch(() => {});
      }
    }
    const why = rule.blockMessage || `AutoMod: ${rule.name}`;
    const dm = (text) => member.user.createDM().then((c) => c.send(text)).catch(() => {});
    // One action: 'w' | 't' | 'k' | 'b' | 'rn'. `label` prefixes its alert text; alias timeouts also DM (the rule's own never did).
    const act = async ({ action, dur, reason, nick: template }, label = '') => {
      if (gone) return;
      if (action === 'rn') {
        const n = nickFrom(template, member) || null, key = `${guild.id}:${member.id}`;
        if (n) renamed.set(key, n); // before the edit, as above: our own rename isn't a name change to check
        const ok = await member.edit({ nick: n, reason: `AutoMod: ${rule.name}` }).then(() => true, () => (renamed.delete(key), false));
        if (ok) await dm(`✏️ Your nickname in **${guild.name}** was ${n ? `changed to **${n}**` : 'removed'}: ${reason}`);
        return done.push(ok ? `${label}${n ? `renamed to ${n}` : 'removed the nickname'}` : `${label}couldn't rename (check my Manage Nicknames permission/role position)`);
      }
      if (nick && (action === 'k' || action === 'b')) return; // renamed instead; a failed rename falls back to the kick/ban
      if (action === 'w') {
        const { count, auto } = await warnMember({ guild, target: member, targetId: member.id, reason, by: client.user?.id, dm, autoActions: opts.autoActions, via: `AutoMod: ${rule.name}` });
        gone = auto.applied === 'kick' || auto.applied === 'ban';
        return done.push(`${label}warned (warning #${count})${auto.text ? `; ${auto.text.trim()}` : ''}`);
      }
      if (action === 't') {
        const ok = await member.timeout(parseDuration(dur), `AutoMod: ${rule.name}`).then(() => true, () => false);
        if (ok) logAction(guild.id, member.id, { action: 't', dur, reason: reason ?? why, by: client.user?.id, via: `AutoMod: ${rule.name}` });
        if (ok && label) await dm(`🔇 You were timed out in **${guild.name}** for ${dur}: ${reason}`);
        return done.push(ok ? `${label}timed out for ${dur}` : `${label}couldn't time out (check my role position)`);
      }
      const ban = action === 'b';
      await dm(`${ban ? '🔨 You were banned from' : '👢 You were kicked from'} **${guild.name}**${ban && dur ? ` for ${dur}` : ''} by AutoMod: ${reason}`); // DM first, before we lose a shared server
      gone = await (ban ? guild.ban(member.id, banOptions(`AutoMod: ${rule.name}`, dur))
        : member.kick(`AutoMod: ${rule.name}`).then(() => message && purge(guild, member.id, PURGE_MS))).then(() => true, () => false); // a name rule: the name is the problem, and the purge costs ~40 API calls
      if (gone) logAction(guild.id, member.id, { action, dur: dur ?? undefined, reason, by: client.user?.id, names, via: `AutoMod: ${rule.name}` }); // names: for ban evasion checks
      done.push(gone ? `${label}${ban ? 'banned' : 'kicked'}${ban && dur ? ` for ${dur}` : ''}` : `${label}couldn't ${ban ? 'ban' : 'kick'} (check my permissions/role position)`);
    };
    if (rule.timeout) await act({ action: 't', dur: rule.timeout });
    if (rule.warn) await act({ action: 'w', reason: why });
    if (rule.alias) {
      const inline = isInline(rule.alias);
      const [name, text] = inline ? inlineAlias(rule) : [rule.alias, opts.actionAliases];
      const al = resolveAlias(name, guild.id, member.id, text);
      if (!al) done.push(`alias \`${rule.alias}\` not found (Settings › Aliases)`);
      else {
        if (al.violation) addViolation(al.violation.key, al.violation.at, al.violation.expires, al.action === 'k' || al.action === 'b'); // counts towards its escalation
        await act(al, inline ? 'action: ' : `alias ${rule.alias}: `);
      }
    }
    if (rule.ban || rule.kick) await act({ action: rule.ban ? 'b' : 'k', reason: why }); // ban wins over kick
    if (rule.alertChannel) {
      const quote = (content || files.map((a) => a.filename).join('\n')).slice(0, 1000).trimEnd().replace(/^/gm, '> ');
      const where = message ? `<@${member.id}> in <#${message.channelId}>${message.paste ? ` (in the paste they linked, <https://${message.paste}>)` : ''}` : `the name of <@${member.id}>`;
      // No pings: the quote is the member's own text (a mention spam rule's alert would ping everyone it mentioned again).
      await client.channels.send(rule.alertChannel, { content: `🛡️ AutoMod **${rule.name}** flagged ${where}${done.length ? ` (${done.join(', ')})` : ''}.\nMatched: \`${String(hit).replace(/`/g, "'").slice(0, 100)}\`\n${quote}`, allowedMentions: { parse: [] } })
        .catch((e) => console.error(`automod alert: ${e.message}`));
    }
    if (blocked) return true; // gone: no point checking more rules
    if (gone) break; // kicked or banned: later rules would only fail or warn them again
  }
  return message ? false : hits;
}
