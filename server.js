import { createServer } from 'node:http';
import { gzipSync } from 'node:zlib';
import { loadRules, parseRule, parseRulesJson, saveRules } from './automod.js';
import { AsyncLocalStorage } from 'node:async_hooks';
import { parseSlow } from './slowmode.js';
import { readFileSync } from 'node:fs';
import { readJson, writeJson as saveJson } from './store.js';
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { daily, summary } from './insights.js';
import { NOTIFY_TYPES, loadNotifications, saveNotifications, userTag } from './notify.js';
import { limit } from './ratelimit.js';
import { checkLua, customScripts, SCRIPT_FILE, SCRIPT_TIMEOUT_MS } from './scripts.js';
import { badPunishScript, GIT_HOSTS_DEFAULT, parseKeys as vtKeys, PUNISH_DEFAULT } from './reposcan.js';
import { ticketSetting } from './tickets.js';
import { parseGrants } from './roles.js';
import { LIMIT as INVITE_LIMIT } from './invites.js';
import { LIMIT_KEYS, limitFor, whitelisted } from './watchdog.js';
import { API, cookies, finishLogin, seal, SESSION_MS, setCookie, startLogin, unseal } from './auth.js';
import { BUILTIN, COMMANDS, LUA_OTHER, LONG_NAMES, listGuildItems, listGuilds, aliasesFromRows, parseDuration, parseActionAliases, parseAutoActions, editMessage, loadMessage, parseMessageRef, sendMessage, sendReactionRolePanel, sendTicketPanel, startBot, status, WARN_FILE, NOTE_FILE, ACTION_FILE, CUSTOM_FILE, adminGuilds, customCommands, fetchMissingNames, memberName, nameChecks, startNameCheck } from './bot.js';

const CONFIG_FILE = new URL('./config.json', import.meta.url);
const HOST = process.env.HOST ?? '0.0.0.0';
const PORT = Number(process.env.PORT ?? 16687);

const writeJson = (f, d) => saveJson(f, d, 2);

// token and password are global; everything else is per community, in guilds: { guildId: { prefix, jtc, ... } }.
const config = { token: '', guilds: {}, ...readJson(CONFIG_FILE) };
if (!config.password) {
  config.password = randomBytes(12).toString('base64url');
  writeJson(CONFIG_FILE, config);
  console.log(`Web UI login -> user: admin  password: ${config.password}  (stored in config.json)`);
}
if (!config.sessionSecret) { config.sessionSecret = randomBytes(32).toString('base64url'); writeJson(CONFIG_FILE, config); } // signs login cookies

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

// Fluxer login (auth.js): on once a client secret is saved. The password keeps working until the first Fluxer login
// succeeds (oauthVerified), so a wrong secret can't lock anyone out; to go back to the password, remove oauthSecret
// and oauthVerified from config.json on the server.
// The bot's application: its ID is the OAuth2 client ID, and its owner may always log in. shortcut: refetched every 10 min.
let app = null, appAt = 0;
async function appInfo(fresh = false) {
  if (config.token && (fresh || Date.now() - appAt > 600e3)) {
    appAt = Date.now();
    const j = await fetch(`${API}/oauth2/applications/@me`, { headers: { Authorization: `Bot ${config.token}` } }).then((r) => (r.ok ? r.json() : null)).catch(() => null);
    if (j?.id) {
      app = { id: String(j.id), owner: j.owner?.id ? String(j.owner.id) : null, ownerName: userTag(j.owner) ?? null, redirectUris: Array.isArray(j.redirect_uris) ? j.redirect_uris : null };
      if (config.oauthClientId !== app.id || config.ownerId !== app.owner) Object.assign(config, { oauthClientId: app.id, ownerId: app.owner, ownerName: app.ownerName }), writeJson(CONFIG_FILE, config);
    }
  }
  return app ?? (config.oauthClientId ? { id: config.oauthClientId, owner: config.ownerId ?? null, ownerName: config.ownerName ?? null } : null); // Fluxer unreachable: the last known
}
appInfo(); // now, so Settings › General can name the owner before anyone logs in
const isOwner = async (uid) => Boolean(uid) && (await appInfo())?.owner === uid;
// Per request (several people can use the site at once): { gid, viewer, owner, allowed, selfOrigin }. gid: the picked community;
// viewer: who is looking; owner: the bot's owner (or the password), who can change everything; allowed: for anyone else, the
// IDs of the communities they can edit (where they have Administrator); selfOrigin: this request's address (for the callback URL).
const store = new AsyncLocalStorage();
const R = () => store.getStore();
/** The page shown to anyone not logged in: no community names or anything else from the panel. */
function loginPage(msg, password, oauth) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Onyx</title>
<style>body{font:15px system-ui,sans-serif;background:#111114;color:#ddd;display:grid;place-items:center;min-height:100vh;margin:0}main{background:#1c1c22;padding:2em;border-radius:8px;max-width:26em;text-align:center}
a.b,button{display:inline-block;padding:.6em 1.2em;background:#5865f2;color:#fff;border:0;border-radius:4px;text-decoration:none;font:inherit;cursor:pointer}.err{background:#4a2224;padding:.6em;border-radius:4px}
input{padding:.5em;font:inherit;width:100%;box-sizing:border-box;background:#222;color:#ddd;border:1px solid #444;border-radius:4px;margin:.3em 0 .8em}label{display:block;text-align:left}</style></head>
<body><main><img src="/logo-icon.svg" alt="" width="64"><h1>Onyx</h1>${msg ? `<p class="err" role="alert">${esc(msg)}</p>` : ''}
${oauth ? '<p><a class="b" href="/login">Log in with Fluxer</a></p>' : ''}${password ? `${oauth ? '<p>or</p>' : ''}<form method="post" action="/password">
<input type="text" name="username" autocomplete="username" value="admin" hidden aria-hidden="true">
<label for="pw">Password</label><input id="pw" name="password" type="password" autocomplete="current-password" required autofocus><button>Log in</button></form>` : ''}</main></body></html>`;
}

/** The password, compared in constant time (HMACs: equal length whatever was typed). */
const pwMac = (p) => createHmac('sha256', config.sessionSecret).update(String(p)).digest();
const rightPassword = (p) => timingSafeEqual(pwMac(p), pwMac(config.password));
/** Marks a password session: changing the password ends every one of them. */
const pwTag = () => pwMac(config.password).toString('base64url').slice(0, 22);
// Wrong passwords per address: 10 in 15 minutes, then refused until the window ends.
// shortcut: behind a proxy every visitor shares the proxy's address, so guessing there can lock the password out for everyone for 15 min.
const failures = new Map(); // address -> [times]
const FAIL_MAX = 10, FAIL_MS = 15 * 60e3;

const PAGES = {
  '/': 'Dashboard', '/commands': 'Documentation', '/automod': 'AutoMod', '/messages': 'Messages', '/history': 'Moderation history', '/notifications': 'Notifications',
  '/settings': 'General', '/moderation': 'Moderation', '/aliases': 'Aliases', '/custom': 'Custom commands', '/scripts': 'Custom Lua', '/voice': 'Join to Create', '/tickets': 'Tickets', '/reactionroles': 'Reaction roles',
};
/** Communities to pick from: the ones the bot is in, plus any with saved settings (the bot may be offline). */
function communities() {
  const live = listGuilds().map((g) => ({ id: g.id, name: g.name }));
  if (!R().owner) return live.filter((g) => R().allowed.includes(g.id));
  return [...live, ...Object.keys(config.guilds).filter((id) => !live.some((g) => g.id === id)).map((id) => ({ id, name: id }))];
}
const gc = () => config.guilds[R().gid] ?? {}; // read only: saving creates the entry
const prefix = () => gc().prefix || '%';
const NO_COMMUNITY = 'No community picked. Start the bot so it can list the communities it is in, then pick one at the top left.';
const COMMUNITY_PAGES = ['/', '/notifications', '/history', '/automod', '/settings', '/moderation', '/aliases', '/custom', '/scripts', '/voice', '/tickets', '/reactionroles'];
const pre = () => esc(prefix());
/** May this request change the anti-nuke limits and whitelist: the bot's owner, or a user whitelisted here (non-owners only reach communities where they're admin). */
const mayEditNuke = () => R().owner || whitelisted(R().viewer?.uid, gc());
/** May this request send to or read `channelId`: the owner anywhere; others only in the picked community. */
const mayUse = (channelId) => R().owner || listGuildItems().channels.some((c) => c.id === channelId && c.guildId === R().gid);
/** A user for tables: cached username (if any) and ID. */
const who = (id) => { const n = memberName(R().gid, id); return `${n ? `${esc(n)} ` : ''}<code>${esc(id)}</code>`; };
const hint = (html) => `<p class="hint">${html}</p>`;
/** A one-button POST form that asks before doing something that can't be undone. `ask` is fixed text without quotes. */
const dangerForm = (action, name, value, label, ask) => `<form method="post" action="${action}" style="display:inline" onsubmit="return confirm('${ask}')">
<input type="hidden" name="${name}" value="${esc(value)}"><button class="danger">${label}</button></form>`;
const LENGTHS = 'A number and a unit: <code>s</code> seconds, <code>m</code> minutes, <code>h</code> hours, <code>d</code> days, <code>w</code> weeks';
/** One AutoMod rule's form; `r` is a stored rule or rejected form input (strings / "on"). */
function ruleForm(r, id, open) {
  const v = (k) => esc(Array.isArray(r[k]) ? r[k].join('\n') : r[k] ?? '');
  const on = (k) => (r[k] === true || r[k] === 'on' ? 'checked' : '');
  const ids = (k) => [].concat(r[k] ?? []).join(',');
  const type = ['mention_spam', 'member_name', 'attachment'].includes(r.type) ? r.type : 'keyword';
  const TYPES = { keyword: 'Keyword', mention_spam: 'Mention spam', member_name: 'Member name', attachment: 'Attachments' };
  const aliases = parseActionAliases(gc().actionAliases).aliases;
  const box = (k, label) => `<label style="display:inline;margin-right:1em"><input type="checkbox" name="${k}" style="width:auto" ${on(k)}> ${label}</label>`;
  return `<details class="card" style="margin:.6em 0" ${open ? 'open' : ''}><summary style="cursor:pointer;padding:.5em 0"><b>${esc(r.name || 'New rule')}</b>
${id ? ` · ${TYPES[type]} · ${r.enabled === true || r.enabled === 'on' ? 'on' : '<span style="color:#888">off</span>'}` : ''}</summary>
<form method="post" action="/automod-save" data-guard><input type="hidden" name="id" value="${esc(id)}">
<div class="row"><div><label>Rule name</label><input name="name" value="${v('name')}" maxlength="100" required></div>
<div><label>Type</label><select name="type">
${Object.entries(TYPES).map(([k, n]) => `<option value="${k}" ${k === type ? 'selected' : ''}>${n}</option>`).join('')}</select></div></div>
<p class="hint only-mn">Checks each member's username, display name and server nickname when they join and whenever one of them changes.
Members already in the server are only checked once they change a name.
A member with a server nickname is judged by the nickname only, since it's the name the server shows: giving them a normal nickname is fine even if their username isn't.
A match gives the member a random nickname (like <code>CleverOtter</code>) and DMs them to change their name. If Kick or Ban is ticked below, the member is kicked or banned instead of renamed; a kick or ban from an alias only happens if the rename fails.</p>
<p>${box('enabled', 'Enabled')}</p>
<fieldset class="only-kw"><legend>What to look for</legend>
<label>Words or phrases to look for</label><textarea name="keywords" rows="3">${v('keywords')}</textarea>
${hint(`One per line, or separated by commas. Capital letters make no difference. A plain entry only matches a whole word: <code>cat</code> matches "a cat" but not "catalog".
Put <code>*</code> where extra letters are allowed: <code>cat*</code> also matches "catalog", <code>*cat</code> also matches "bobcat", and <code>*cat*</code> matches anywhere, even inside "education".
A "word" is everything between two spaces, so punctuation is part of it: <code>cat</code> does not match "cat!", but <code>cat*</code> does. Up to 1000 entries of up to 60 characters each.`)}
<label>Patterns (regular expressions; advanced, optional)</label><textarea name="regex" rows="2">${v('regex')}</textarea>
${hint('One per line, for things a word list cannot describe, such as links. Capital letters make no difference. <code>{git}</code> stands for GitHub or any Git instance Malguard scans (Settings › Moderation), so <code>(?!{git}/[\\w-]+/[\\w.-]+)</code> lets their repo links through. Up to 10 patterns of up to 260 characters each.')}
<label>Exceptions (optional)</label><textarea name="allow" rows="2">${v('allow')}</textarea>
${hint('Words that are fine even though they contain something from the list above. Example: you look for <code>*cat*</code> but list <code>education</code> here. Written the same way as the words above; up to 100.')}
<p>${box('skipPastes', "Don't check Pastebin pastes")}</p>
${hint('The text of a <code>pastebin.com</code> paste linked in a message is checked like the message itself, and a match deletes the message. Tick this for rules about how a message looks rather than what it says, such as newline spam or markdown headers: code in a paste would trip them.')}</fieldset>
<fieldset class="only-at"><legend>Which files</legend>
<label>File types or names to block</label><textarea name="blockTypes" rows="2" placeholder="exe, bat, cmd, scr">${v('blockTypes')}</textarea>
${hint('File extensions, one per line or separated by commas, with or without the dot. A file is judged by its last extension, so <code>photo.png.exe</code> counts as <code>exe</code>. An entry with a dot in it, such as <code>message.txt</code>, blocks files with exactly that name (any capitals).')}
<label>Only allow these file types (optional)</label><textarea name="allowTypes" rows="3" placeholder="png, jpg, gif, mp4, txt">${v('allowTypes')}</textarea>
${hint('If you list any, every other file type matches the rule, including files with no extension at all. Leave it empty to only block the types above.')}
<p>${box('fakeImages', 'Catch renamed images: an image file (png, jpg, gif, webp…) that isn\'t really one, so it won\'t display')}</p>
${hint('The bot reads the first few bytes of each image file to check. If it can\'t download the file, the file is let through.')}</fieldset>
<fieldset class="only-ms"><legend>Mention limit</legend><!-- other types store 0: a hidden value under min=1 silently blocks the browser's submit -->
<label>Most users and roles one message may mention (1 to 50)</label><input name="mentionLimit" type="number" min="1" max="50" value="${type === 'mention_spam' ? v('mentionLimit') : ''}">
${hint('A message that mentions more than this matches the rule. Mentioning the same user or role twice counts once.')}</fieldset>
<fieldset><legend>What happens when a message matches</legend>
${hint('Use as many of these as you like. At least one is needed.')}
<p class="only-msg">${box('block', 'Delete the message')}</p>
<label>Explanation sent to the member by DM (optional, up to 150 characters)</label><input name="blockMessage" value="${v('blockMessage')}" maxlength="150">
${hint('Sent when a message is deleted; left empty, a standard explanation is sent. It is also the reason given for Warn, Kick and Ban below (left empty, that reason is the rule name).')}
<div class="row"><div><label>Tell staff: post an alert in this channel (optional)</label>${picker('alertChannel', channels(TEXT), ids('alertChannel'), false, 'No alert')}
${hint('The alert shows who wrote the message, where, what matched and what was done.')}</div>
<div><label>Time the author out for (optional)</label><input name="timeout" value="${v('timeout')}" autocomplete="off">
${hint(`${LENGTHS}. For example <code>60s</code>, <code>10m</code> or <code>1h</code>. At most <code>4w</code>.`)}</div></div>
<p>${box('warn', 'Warn the author')}${box('kick', 'Kick the author')}${box('ban', 'Ban the author')}</p>
${hint(`A warning given here is recorded exactly like one from <code>${pre()}w</code>, so it also counts towards the automatic actions under Settings › <a href="/moderation">Moderation</a>. If both Kick and Ban are ticked, the author is banned.`)}
<label>Alias or escalating action (optional)</label>
<input name="alias" value="${v('alias')}" list="aliases-${esc(id || 'new')}" maxlength="500" autocomplete="off">
<datalist id="aliases-${esc(id || 'new')}">${[...aliases.keys()].map((k) => `<option value="${esc(k)}">`).join('')}</datalist>
${hint(`For a punishment that gets tougher each time the same person breaks this rule. Do one of these:
<br>• Type the name of an alias from Settings › <a href="/aliases">Aliases</a>. The rule then does whatever that alias does, and shares its count of past offences.
<br>• Write the actions here, the same way as an alias's actions. Example: <code>warn Breaking the rules; timeout 1h; ban; expires 30d</code> gives a warning the 1st time, a 1 hour timeout the 2nd time and a ban from the 3rd time on, and stops counting an offence after 30 days. Steps written here keep their own count for this rule only.
<br>The full format is explained under <a href="/commands#actions">Actions</a> in the Documentation.`)}</fieldset>
<fieldset><legend>Who and where this rule ignores</legend><div class="row">
<div><label>Members with any of these roles (up to 20)</label>${picker('exemptRoles', roles(), ids('exemptRoles'), true)}</div>
<div class="only-msg"><label>Messages in these channels or categories (up to 50)</label>${picker('exemptChannels', channels([...CATEGORY, ...MESSAGES]), ids('exemptChannels'), true)}
${hint('A category covers every channel in it, including ones created later, such as new tickets.')}</div></div>
<label>Only new accounts: accounts created less than this long ago (optional)</label><input name="newerThan" value="${v('newerThan')}" autocomplete="off">
${hint(`${LENGTHS}. For example <code>7d</code>. Left empty, the rule applies to every account. Useful for catching people back on a new account to dodge a ban, such as a first message of "I'm back".`)}</fieldset>
<p><button>${id ? 'Save rule' : 'Create rule'}</button>
${id ? `<button class="danger" formaction="/automod-delete" formnovalidate onclick="return confirm('Delete this rule?')">Delete rule</button>` : ''}</p></form></details>`;
}

// Channel kinds for pickers (Fluxer channel types).
const TEXT = [0, 5], VOICE = [2], CATEGORY = [4], MESSAGES = [0, 2, 5], FORUM = [15];
// Only the current community's, unless `any` (the Messages page can post anywhere).
const channels = (types, any) => listGuildItems().channels.filter((c) => types.includes(c.type) && ((any && R().owner) || c.guildId === R().gid))
  .map((c) => ({ ...c, name: c.type === 4 ? c.name : `${c.type === 2 ? '🔊' : '#'}${c.name}` }));
const roles = () => listGuildItems().roles.filter((r) => r.guildId === R().gid);

/**
 * Searchable picker for channel/role IDs: checkboxes (multiple) or radio buttons (one, with "None").
 * `selected` is the stored IDs in any form; IDs the bot can't see stay listed as "unknown" so saving doesn't drop them.
 * Bot offline (nothing to list): a plain text box for pasting IDs.
 */
// Role colour dot (0 = no colour: grey, like the default role colour); channels have no colour.
const swatch = (i) => (i.color === undefined ? '' : `<i class="dot" style="background:#${(i.color || 0x99aab5).toString(16).padStart(6, '0')}"></i>`);
function picker(name, items, selected, multiple, none = 'None') {
  const sel = new Set(String(selected ?? '').match(/\d{15,}/g) ?? []);
  if (!items.length) return `<input name="${name}" value="${esc([...sel].join(', '))}" placeholder="Bot is offline: paste ID(s)" autocomplete="off">`;
  const known = new Set(items.map((i) => i.id));
  const all = [...items, ...[...sel].filter((id) => !known.has(id)).map((id) => ({ id, name: `unknown (${id})`, guild: '' }))];
  const type = multiple ? 'checkbox' : 'radio';
  const opt = (i) => `<label class="pick" data-s="${esc(`${i.name} ${i.guild}`.toLowerCase())}" data-n="${esc(i.name)}"><input type="${type}" name="${name}" value="${esc(i.id)}" ${sel.has(i.id) ? 'checked' : ''}> ${swatch(i)}${esc(i.name)} <small>${esc(i.guild)}</small></label>`;
  const noneOpt = multiple ? '' : `<label class="pick" data-n=""><input type="radio" name="${name}" value="" ${sel.size ? '' : 'checked'}> ${esc(none)}</label>`;
  const summary = all.filter((i) => sel.has(i.id)).map((i) => esc(i.name)).join(', ') || esc(none);
  return `<input type="hidden" name="${name}" value=""><details class="picker" data-none="${esc(none)}"
onchange="this.querySelector('summary').textContent=[...this.querySelectorAll('input:checked')].map((i)=>i.parentElement.dataset.n).filter(Boolean).join(', ')||this.dataset.none">
<summary>${summary}</summary><input type="search" placeholder="Search…" autocomplete="off"
oninput="for(const l of this.nextElementSibling.children)l.hidden=l.dataset.s!=null&&!l.dataset.s.includes(this.value.toLowerCase())">
<div class="opts">${noneOpt}${all.map(opt).join('')}</div></details>`;
}

const LOGO = readFileSync(new URL('./logo-icon.svg', import.meta.url));
/** Dashboard insights for the picked community: members, activity and warnings over 7 and 30 days. */
function insightsHtml() {
  if (status.state !== 'online') return '<p>Shown while the bot is online.</p>';
  const guilds = listGuilds().filter((g) => g.id === R().gid);
  if (!guilds.length) return `<p>${R().gid ? 'The bot is not in the picked community.' : NO_COMMUNITY}</p>`;
  const warns = Object.entries(readJson(WARN_FILE));
  const n = (x) => Number(x).toLocaleString('en');
  return guilds.map((g) => {
    const [w7, w30] = [7, 30].map((days) => summary(g.id, days));
    const recent = (days) => warns.filter(([k]) => k.startsWith(`${g.id}:`)).flatMap(([, l]) => l).filter((w) => Date.parse(w.at) >= Date.now() - days * 86400e3);
    const reasons = Object.entries(recent(30).reduce((o, w) => ({ ...o, [w.reason]: (o[w.reason] ?? 0) + 1 }), {})).sort((a, b) => b[1] - a[1]).slice(0, 5);
    const row = (label, a, b) => `<tr><td>${label}</td><td>${a}</td><td>${b}</td></tr>`;
    const net = (s) => (s.joins - s.leaves > 0 ? '+' : '') + n(s.joins - s.leaves);
    const days = daily(g.id, 14), max = Math.max(1, ...days.map(([, m]) => m));
    const bars = days.map(([d, m]) => `<div title="${d}: ${n(m)} messages" style="flex:1;display:flex;flex-direction:column;justify-content:flex-end;align-items:center;font-size:11px;color:#999">
<div style="width:70%;background:#6d5ae0;border-radius:3px 3px 0 0;height:${Math.round((m / max) * 80)}px"></div>${d.slice(8)}</div>`).join('');
    const list = (items, empty) => (items.length ? `<ol>${items.join('')}</ol>` : `<p class="hint">${empty}</p>`);
    return `<div class="card"><h3 style="margin-top:0">${esc(g.name)}</h3>
<p><b>${g.members == null ? '?' : n(g.members)}</b> members${g.online == null ? '' : `, <b>${n(g.online)}</b> online now`}.</p>
<table><tr><th></th><th>Last 7 days</th><th>Last 30 days</th></tr>
${row('New members', n(w7.joins), n(w30.joins))}${row('Members who left', n(w7.leaves), n(w30.leaves))}${row('Change in members', net(w7), net(w30))}
${row('Messages sent', n(w7.messages), n(w30.messages))}${row('Active members (sent at least one message)', n(w7.active), n(w30.active))}
${row('Warnings given', n(recent(7).length), n(recent(30).length))}</table>
<h3>Messages per day (last 14 days)</h3><div style="display:flex;gap:2px;height:100px;align-items:stretch">${bars}</div>
<div class="row"><div><h3>Busiest channels (last 7 days)</h3>${list(w7.channels.slice(0, 5).map(([c, m]) => `<li>#${esc(g.channels.get(c) ?? c)}: ${n(m)} message${m === 1 ? '' : 's'}</li>`), 'No messages yet.')}</div>
<div><h3>Most common warning reasons (last 30 days)</h3>${list(reasons.map(([r, m]) => `<li>${esc(r)}: ${n(m)}</li>`), 'No warnings.')}</div></div>
${hint(w30.since ? `Activity is counted from ${w30.since} (bot messages are not counted).` : 'No activity recorded yet. Joins, leaves and messages are counted from now on; warnings include older ones.')}</div>`;
  }).join('');
}

/** The Aliases editor: one row per alias (name + actions), stored as "name = script" lines in config.actionAliases. */
function aliasRows(text) {
  const row = (name = '', script = '') => `<div class="row alias-row" style="align-items:center;margin:.3em 0">
<input name="aliasName" value="${esc(name)}" placeholder="s" maxlength="32" autocomplete="off" style="flex:0 0 8em">
<input name="aliasScript" value="${esc(script)}" placeholder="timeout 10m Spamming; timeout 1d; ban" autocomplete="off">
<button type="button" class="sec" style="flex:0" title="Remove this alias" aria-label="Remove this alias" onclick="this.parentElement.remove()">✕</button></div>`;
  const rows = String(text ?? '').split('\n').map((l) => l.trim()).filter(Boolean).map((l) => {
    const i = l.indexOf('=');
    return i < 0 ? row('', l) : row(l.slice(0, i).trim(), l.slice(i + 1).trim());
  });
  return `<div class="row" style="font-weight:bold;margin-top:.5em"><span style="flex:0 0 8em">Alias</span><span>Actions</span><span style="flex:0;padding:0 1.2em"></span></div>
<input type="hidden" name="aliasRows" value="1"><div id="aliasList">${rows.join('') || row()}</div><template id="aliasNew">${row()}</template>
<p><button type="button" class="sec" onclick="aliasList.append(aliasNew.content.cloneNode(true))">+ Add alias</button></p>`;
}

/** The Documentation's Actions diagram: one example, each part in its own colour with what may go there. */
const SCRIPT_SVG = '<svg viewBox="0 0 800 285" role="img" style="width:100%;max-width:800px;display:block;margin:.5em 0" font-size="12" fill="none" stroke-width="2" aria-label="Example actions: timeout 10m Spamming; timeout 1d; …; ban; expires 30d. First the action: warn, timeout, kick, ban or rename. After timeout (and optionally ban), a length: a number and a unit, s, m, h, d or w. Then the reason the user is told, which cannot contain a semicolon. Optional later steps, separated by semicolons, each an action only: timeout 1d is the 2nd step, for the 2nd time; more steps (3rd, 4th and so on) can be added after it the same way; ban is the last step here, and the last step repeats from then on. Optional and last: expires and a length, after which an offence stops counting."><g font-family="monospace" font-size="22"><text x="30" y="135" textLength="98" fill="#ff8a65">timeout</text><text x="142" y="135" textLength="42" fill="#4fc3f7">10m</text><text x="198" y="135" textLength="112" fill="#aed581">Spamming</text><text x="310" y="135" textLength="14" fill="#888">;</text><text x="338" y="135" textLength="140" fill="#ce93d8">timeout 1d</text><text x="478" y="135" textLength="14" fill="#888">;</text><text x="548" y="135" textLength="42" fill="#ce93d8">ban</text><text x="520" y="135" textLength="14" fill="#888">;</text><text x="506" y="135" textLength="14" fill="#ce93d8">…</text><text x="590" y="135" textLength="14" fill="#888">;</text><text x="618" y="135" textLength="154" fill="#ffd54f">expires 30d</text></g><path d="M30 110H128M79 110V92" stroke="#ff8a65"/><text x="79" y="52" text-anchor="middle" fill="#ff8a65" font-weight="bold">Action</text><text x="79" y="68" text-anchor="middle" fill="#ddd">warn, timeout, kick,</text><text x="79" y="84" text-anchor="middle" fill="#ddd">ban or rename</text><path d="M142 148H184M163 148V166" stroke="#4fc3f7"/><text x="163" y="182" text-anchor="middle" fill="#4fc3f7" font-weight="bold">Length (only after timeout)</text><text x="163" y="198" text-anchor="middle" fill="#ddd">a number and a unit: s m h d w</text><text x="163" y="214" text-anchor="middle" fill="#ddd">such as 30s, 10m, 1h30m, 2w</text><path d="M198 110H310M254 110V92" stroke="#aed581"/><text x="254" y="52" text-anchor="middle" fill="#aed581" font-weight="bold">Reason</text><text x="254" y="68" text-anchor="middle" fill="#ddd">what the user is told</text><text x="254" y="84" text-anchor="middle" fill="#ddd">any text without ;</text><path d="M338 148H478M408 148V166" stroke="#ce93d8"/><text x="408" y="182" text-anchor="middle" fill="#ce93d8" font-weight="bold">2nd step (optional)</text><text x="408" y="198" text-anchor="middle" fill="#ddd">the 2nd time:</text><text x="408" y="214" text-anchor="middle" fill="#ddd">an action only</text><path d="M548 148H590M569 148V166" stroke="#ce93d8"/><text x="569" y="182" text-anchor="middle" fill="#ce93d8" font-weight="bold">Last step</text><text x="569" y="198" text-anchor="middle" fill="#ddd">repeats from</text><text x="569" y="214" text-anchor="middle" fill="#ddd">then on</text><path d="M618 110H772M695 110V92" stroke="#ffd54f"/><text x="695" y="52" text-anchor="middle" fill="#ffd54f" font-weight="bold">expires (optional, always last)</text><text x="695" y="68" text-anchor="middle" fill="#ddd">a length: an offence this old</text><text x="695" y="84" text-anchor="middle" fill="#ddd">stops counting</text><rect x="501" y="114" width="24" height="29" rx="4" stroke="#ce93d8" stroke-dasharray="4 3"/><path d="M513 148V222" stroke="#ce93d8" stroke-dasharray="4 3"/><text x="513" y="238" text-anchor="middle" fill="#ce93d8" font-weight="bold">+ more steps</text><text x="513" y="254" text-anchor="middle" fill="#ddd">3rd, 4th, …</text></svg>';
const SETTINGS_PAGES = ['/settings', '/moderation', '/aliases', '/custom', '/scripts', '/voice', '/tickets', '/reactionroles'];
/** Why `name` can't be a custom command or script (`kind`), or null. Built-ins win over both, and a name is one or the other. */
function badName(name, kind) {
  // `in {}`: names like __proto__ and constructor can't be stored as plain object keys reliably
  if (!/^[a-z0-9_-]{1,32}$/.test(name) || name in {}) return 'Name must be 1-32 letters, digits, - or _ (and not a reserved word).';
  if (Object.hasOwn(COMMANDS, name) || Object.hasOwn(LONG_NAMES, name) || BUILTIN.includes(name)) return `${prefix()}${name} is a built-in command.`;
  if (kind === 'script' && Object.hasOwn(customCommands(R().gid), name)) return `${prefix()}${name} is already a custom command.`;
  if (kind === 'command' && Object.hasOwn(customScripts(R().gid), name)) return `${prefix()}${name} is already a custom script.`;
  return null;
}
const settingsForm = (path, fields) => `<form method="post" action="/save" data-guard><input type="hidden" name="page" value="${path}">
${fields}
<p><button>Save &amp; restart bot</button></p></form>`;

const sections = {
  '/': () => {
    const color = { online: '#2a2', connecting: '#c90', error: '#c22' }[status.state] ?? '#888';
    return `<div class="card"><p>Status: <b style="color:${color}">${esc(status.state)}</b>${status.user ? ` as ${esc(status.user)}` : ''}${status.error ? ` — ${esc(status.error)}` : ''}</p>
${limit.pausedUntil > Date.now() ? `<p>⏸️ <b>Fluxer is rate-limiting the bot.</b> Every request to Fluxer is paused until <time datetime="${new Date(limit.pausedUntil).toISOString()}">${new Date(limit.pausedUntil).toISOString()}</time> (${limit.waiting} waiting). Commands and AutoMod catch up after that; restarting doesn't help and can make it last longer.</p>`
  : limit.last429 ? hint(`Last Fluxer rate limit: <time datetime="${esc(limit.last429)}">${esc(limit.last429)}</time>.`) : ''}
${R().owner ? `<form method="post" action="/restart" onsubmit="return confirm('Restart the bot? It is offline for a few seconds.')"><button class="sec">Restart bot</button></form>` : ''}</div>
<p>See the <a href="/commands">Documentation</a> for what the bot can do.</p>
<h2>Community insights</h2>${insightsHtml()}`;
  },
  '/commands': () => {
    const p = pre();
    const rows = Object.values(COMMANDS).map((c) => `<tr><td><code>${p}${esc(c.usage)}</code></td>
<td>${esc(c.perm.replace(/(?<=.)(?=[A-Z])/g, ' '))}</td><td>${esc(c.desc.replaceAll('{p}', prefix()))}</td></tr>`).join('');
    return `<table><tr><th>Usage</th><th>Needs permission</th><th>What it does</th></tr>${rows}</table>
<h2>Good to know</h2><ul>
<li><b>Reading the Usage column.</b> Parts in <code>&lt; &gt;</code> are required and parts in <code>[ ]</code> are optional; <code>|</code> means "one of these". Don't type the brackets themselves.</li>
<li><b>Choosing the user.</b> <code>&lt;user&gt;</code> is an @mention, a user ID, or a <b>name</b>: a username (<code>${p}l Onyx#4917</code>, or just <code>${p}l onyx</code>), display name or nickname, in any case; put quotes around one with spaces (<code>${p}l "Some Name"</code>). If several members have that name, the bot lists them, numbered (display name, profile picture and username, without mentioning anyone), and you react with the number of the one you mean or reply to the list with it, within a minute; the list (and your reply) is deleted afterwards. Names only work for members in the server, so not for <code>${p}ub</code>, and <code>${p}r</code> takes role names. You can also leave it out and use the command as a <b>reply</b> to one of the user's messages: replying with <code>${p}t 1d spam</code> times out whoever wrote that message. A user typed in a reply wins over it: an @mention, a user ID, or an exact username with its number (<code>${p}w bob#1234 spam</code> as a reply warns bob, not the message's author); any other first word, even a bare username, is just part of the reason (<code>${p}b sure, evader</code> bans the message's author). <b>Forwarding</b> works too: forward the user's message to any channel the bot can see (a staff channel, say) with the command as the forward's comment, such as <code>${p}l</code>, or type the command there within 2 minutes; replying to a forwarded message also picks its original author. Replying to one of the bot's <b>alerts</b> (AutoMod, Malguard, anti-nuke, staff left) or a <code>${p}l</code> log acts on the member it names, and the alert stays (<code>${p}a s</code> as a reply to an AutoMod alert, say). As with a reply, <code>${p}w</code>, <code>${p}t</code>, <code>${p}k</code> and <code>${p}b</code> then delete the original message. Several users can be given at once, one after another: <code>${p}k @a @b spam</code> or <code>${p}a @a @b s</code> does it to each of them.</li>
<li><b>Several commands in one message.</b> Put <code>;</code> or <code>&amp;</code> between them to run them all, <code>&amp;&amp;</code> to run the next one only if the one before worked, or <code>||</code> to run it only if the one before failed: <code>${p}w @a spam &amp;&amp; ${p}t @a 1h spam</code>, <code>${p}k @a || ${p}b @a</code>. A separator only counts right before <code>${p}</code>, so a reason like "Tom &amp; Jerry" is left alone. Up to 10 commands per message.</li>
<li><b>Silent commands.</b> Add <code>-s</code> (or <code>--silent</code>) anywhere after the command and the bot posts nothing at all: no result, no error, no DM to the user. The action still happens and is logged, and the command message is still deleted. <code>${p}b @a spam -s</code>. In a chain, it applies to the command it's in.</li>
<li><b>Results by DM.</b> Add <code>-dm</code> (or <code>--dm</code>) anywhere after the command and what the bot would post or reply goes to your DMs instead, errors included. The command still runs and does everything else as usual (the user is still DMed about a warning, for example). Handy for <code>${p}l -dm</code> in a ticket, so the opener doesn't see their own log and notes. If your DMs are closed, the bot says so in the channel instead.</li>
<li><b>Editing a command.</b> If the command message is still there (it failed, or the bot can't delete messages), editing it redoes it: the bot undoes what the old version did, runs the new one and edits its reply to match. Removing the command undoes it. Commands that can't be undone (kick, purge, <code>${p}u</code>, <code>${p}dw</code>, <code>${p}dn</code>) are left as they were. AutoMod also checks edited messages.</li>
<li><b>The reason</b> is optional. It is sent to the user by DM and saved in the server's audit log. Without one it reads "No reason provided".</li>
<li><b>Who can use a command.</b> You need the permission shown in the middle column. A command from someone without it is deleted and gets no reply (the bot needs the Manage Messages permission to delete it).</li>
<li><b>Who you can act on.</b> Only users whose highest role is below yours. Nobody can act on the server owner, on themselves or on the bot.</li>
<li><b>Members with no role at all</b> are ignored, except closing their own ticket (<code>${p}tcc</code>, <code>${p}tcn</code>, <code>${p}tc</code>). Members with any role can use <code>${p}help</code> (lists the commands), <code>${p}report [reason]</code> as a reply to a message (or <code>${p}report &lt;user&gt; [reason]</code>) to tell staff about it (the command is deleted and the answer comes by DM), the <a href="/custom">custom commands</a> and the <a href="/scripts">custom Lua</a> commands. Anyone, even with no role, can open a ticket (a private channel with staff) by clicking 🎫 on a ticket panel; <code>${p}open</code> needs Moderate Members. <code>${p}close</code> inside a ticket closes it, and staff can <code>${p}pin [new name]</code> it to move it to the pinned tickets category (see Settings › <a href="/tickets">Tickets</a>).</li>
<li><b>Other names.</b> Each command can also be typed with a longer name: ${Object.entries(LONG_NAMES).map(([l, s]) => `<code>${p}${l}</code> = <code>${p}${s}</code>`).join(', ')}.</li>
<li><b>The prefix</b> is the <code>${p}</code> every command starts with. It can be changed under Settings › <a href="/settings">General</a>.</li></ul>
<h2 id="actions">Actions</h2>
<p>Actions describe a punishment: what to do, why, and how it gets tougher each time the same person offends again. Actions are used by
<a href="#aliases">aliases</a> (Settings › <a href="/aliases">Aliases</a>), by the "Alias or escalating action" field of <a href="/automod">AutoMod</a> rules, and by the malicious GitHub repo punishments (Settings › <a href="/moderation">Moderation</a>). This is everything they can contain:</p>
${SCRIPT_SVG}
<p>Only the first action is required. The simplest useful one is an action and a reason, such as <code>timeout 10m Spamming</code>.</p>
<details class="card guide"><summary>Renaming (rename)</summary>
<p><code>rename</code> changes the member's nickname in the server (up to 32 characters; it needs the Manage Nicknames permission). The new name comes right after it, and can use:</p><ul>
<li><code>{rand}</code>: a random name, such as <code>CleverOtter</code></li>
<li><code>{display}</code>: their current display name</li>
<li><code>{user}</code>: their username</li></ul>
<p>As the first action, a name with spaces goes in quotes so the reason can follow: <code>rename "{display} (muted)" Spamming</code>, or <code>rename {rand} Inappropriate name</code>. As a later step everything after <code>rename</code> is the name, so quotes are optional: <code>warn Inappropriate name; rename {rand}; kick</code>. An empty name, <code>rename ""</code>, removes the nickname. Moderators can do the same by hand with <code>${pre()}rn</code>, and <code>${pre()}u</code> puts the old nickname back.</p></details>
<details class="card guide"><summary>Temporary bans (ban)</summary>
<p><code>ban</code> is permanent, unless a length comes right after it: <code>ban 7d Spamming</code>, or as a later step <code>warn Spamming; ban 7d; ban</code>. From <code>1m</code> to <code>730d</code>; Fluxer lifts the ban by itself.</p></details>
<details class="card guide"><summary>Tougher each time (optional)</summary>
<p>After the reason, add what should happen the 2nd time, the 3rd time and so on, separated by <code>;</code>. Each extra step is only an action; the reason stays the same.</p>
<p>Example: <code>timeout 10m Spamming; timeout 1d; ban</code></p><ul>
<li>The 1st time for a user: a 10 minute timeout. The 2nd time: a 1 day timeout. The 3rd time and every time after: a ban. The last step keeps repeating.</li>
<li>The count is kept separately for each user and each set of actions: per alias, or per AutoMod rule for steps written in the rule itself. An AutoMod rule that names an alias shares that alias's count.</li>
<li>Undoing the action with <code>${pre()}u</code> takes it off the count again (a kick can't be undone, so it stays counted).</li>
<li>Because <code>;</code> separates the steps, a reason can't contain one.</li></ul>
</details><details class="card guide"><summary>Forgetting old offences (optional)</summary>
<p>As the last part, add <code>expires</code> and a length. An offence then stops counting once it is that old. Without <code>expires</code>, offences count forever.</p>
<p>Example: <code>warn Spamming; kick; ban; expires 30m</code></p><ul>
<li>One offence: a warning. A second one within 30 minutes: a kick. If the second one comes later than that, the first is already forgotten, so it is a warning again.</li>
<li>Once a user has been kicked or banned this way, the offences counted up to then are never forgotten. In the example, a kicked user who comes back and offends again is banned, however much later that is.</li></ul></details>
<h2 id="aliases">Aliases</h2><p>An alias is a short name for a list of <a href="#actions">actions</a>, set up under Settings › <a href="/aliases">Aliases</a>. Moderators type the short name instead of the whole thing, so the same offence always gets the same punishment.
An alias name is short and has no spaces. The examples below use alias <code>s</code> with the actions <code>timeout 10m Spamming</code>.</p><ul>
<li><code>${pre()}a @user s</code> runs it: a 10 minute timeout for "Spamming". The short form is <code>${pre()}as @user</code>, or <code>${pre()}${pre()}s @user</code>. Both also work without <code>@user</code>, as a reply to one of the user's messages.</li>
<li>An alias can also stand in for the reason of another command: <code>${pre()}k @user s</code> (short form <code>${pre()}ks @user</code>) kicks for "Spamming". The command that was typed decides what happens; only the reason comes from the alias. With the short form, anything typed after it is added to the reason as a note: <code>${pre()}wx bowser gif</code> warns for "NSFW content — bowser gif". Typed out in full (<code>${pre()}k @user s</code>), the alias name must be the whole reason. It adds to the alias's count of offences too.</li>
<li><code>${pre()}t @user s</code> also takes the length from the alias, unless a length is typed.</li>
<li>To delete an alias, press ✕ on its row under Settings › <a href="/aliases">Aliases</a>, then Save.</li></ul>`;
  },
  '/messages': (f) => {
    const v = (k) => `name="${k}" value="${esc(f[k])}"`;
    const editing = Boolean(f.messageId);
    const chans = channels(MESSAGES, true);
    return `<h2>${editing ? `Editing message ${esc(f.messageId)}` : 'Send a message'}</h2>
<form method="post" action="/send"><input type="hidden" ${v('messageId')}>
<label>Channel</label>${picker('channel', chans, f.channel, false, 'Pick a channel')}
<label>Message text</label><textarea name="content" rows="3">${esc(f.content)}</textarea>
<fieldset><legend>Embed (optional)</legend>
${hint('A coloured box under the message text. Leave everything here empty to send plain text only.')}
<div class="row"><div><label>Title</label><input ${v('title')}></div><div><label>Title link URL</label><input ${v('url')} type="url"></div></div>
<label>Description</label><textarea name="description" rows="4">${esc(f.description)}</textarea>
<div class="row"><div><label>Color</label><input name="color" type="color" value="${esc(f.color || '#5865f2')}" style="height:2.4em"></div>
<div><label>Author</label><input ${v('author')}></div><div><label>Footer</label><input ${v('footer')}></div></div>
<div class="row"><div><label>Image URL</label><input ${v('image')} type="url"></div><div><label>Thumbnail URL</label><input ${v('thumbnail')} type="url"></div></div>
<label><input type="checkbox" name="timestamp" value="${esc(f.timestamp || 'now')}" style="width:auto" ${f.timestamp ? 'checked' : ''}>
${f.timestamp && f.timestamp !== 'now' ? `Keep timestamp (${esc(f.timestamp)})` : 'Add current timestamp'}</label>
</fieldset><p><button>${editing ? 'Save edit' : 'Send'}</button> ${editing ? '<a href="/messages">Cancel</a>' : ''}</p></form>
<h2>Edit a message the bot sent</h2>
<form method="post" action="/load">
<label>Message link, or message ID</label><input name="ref" required autocomplete="off">
${hint('To get a link: right-click the message and copy its link. It is loaded into the form above.')}
<label>Channel (only needed for a bare message ID)</label>${picker('channel', chans, '', false, 'Taken from the link')}
<p><button class="sec">Load message</button></p></form>`;
  },
  '/automod': (f) => {
    const rules = loadRules(R().gid);
    // A rejected save comes back in `f`: show what was typed, not the stored rule.
    const forms = rules.map((r) => ruleForm(f.id === r.id ? f : r, r.id, f.id === r.id)).join('');
    return `<p>AutoMod checks every message as it is sent, and (with Member name rules) members' names. Each rule below says what to look for and what to do when a message matches.</p><ul>
<li>A rule only works while <b>Enabled</b> is ticked.</li>
<li>The server owner and members with the Manage Server or Administrator permission are never checked.</li>
<li>A message that AutoMod deletes is not run as a command either.</li>
<li>Messages sent while the bot was offline (a restart, or a lost connection) are checked as soon as it is back. Commands typed in that time are not run.</li></ul>
<h2>Check everyone now</h2><div class="card" id="namecheck"${nameChecks[R().gid]?.state === 'running' ? ' data-running' : ''}>${(() => {
  const c = nameChecks[R().gid], n = (x) => Number(x ?? 0).toLocaleString('en');
  const names = rules.filter((r) => r.enabled && r.type === 'member_name').length;
  const state = !c ? '' : `<p>${c.state === 'running' ? `⏳ Checking: ${n(c.done)} of about ${n(c.total)} members so far` : c.state === 'done' ? `✅ Last check: ${n(c.done)} members` : `❌ The last check stopped after ${n(c.done)} members: ${esc(c.error)}`}, ${n(c.matched)} matched a rule (started <time datetime="${esc(c.at)}">${esc(c.at)}</time>).
${c.state === 'running' ? 'This updates by itself.' : ''}</p>
${c.state === 'running' && Date.now() - c.last > 30e3 ? `<p>⏸️ No progress for ${Math.round((Date.now() - c.last) / 60e3) || 'under 1'} min: Fluxer is probably rate-limiting the bot (it then waits up to about 10 minutes). It carries on by itself; commands and AutoMod are slow until then.</p>` : ''}`;
  return `<p>Member name rules normally check a member only when they join or change a name. This checks every member's names now, against the ${names} enabled Member name rule(s), and does what those rules say to everyone who matches: they can be kicked or banned. Fluxer allows 20 kicks per 10 seconds, so many matches take a little while.</p>
${state}<form method="post" action="/automod-check-all" onsubmit="return confirm('Check every member now? Everyone whose name matches an enabled Member name rule gets that rule\'s actions, such as a kick or ban.')">
<button class="danger" ${!names || c?.state === 'running' ? 'disabled' : ''}>Check everyone now</button></form>${names ? '' : hint('Turn on or add a Member name rule first.')}`;
})()}</div>
${nameChecks[R().gid]?.state === 'running' ? `<script>
// While a check runs: fetch this page every 3 s and swap in just the status card, so edits in the rule forms survive.
(async()=>{for(let c=document.getElementById('namecheck');c?.hasAttribute('data-running');){
  await new Promise((r)=>setTimeout(r,3000))
  const n=await fetch('/automod').then((r)=>r.text()).then((t)=>new DOMParser().parseFromString(t,'text/html').getElementById('namecheck')).catch(()=>null)
  if(!n)continue // a failed fetch (e.g. the bot restarting): try again
  for(const t of n.querySelectorAll('time')){const d=new Date(t.dateTime);if(!isNaN(d))t.textContent=d.toLocaleString([],{dateStyle:'medium',timeStyle:'short'})}
  c.replaceWith(n);c=n
}})()
</script>` : ''}
${forms}<h2>New rule</h2>${ruleForm(f.id === '' ? f : { enabled: true, block: true, type: 'keyword' }, '', f.id === '' || !rules.length)}
<h2 id="json">JSON</h2><details class="card" ${'json' in f ? 'open' : ''}><summary style="cursor:pointer;padding:.5em 0">Edit all rules as JSON</summary>
<p>All the rules above as text, for backing up, copying to another server or editing many at once.
Saving here <b>replaces every rule</b> with what is in the box. Each rule is checked the same way as in the form, and nothing is saved if any rule has a mistake.</p>
<p>Fields of a rule: <code>name</code> (text), <code>enabled</code> (true or false), <code>type</code> (<code>"keyword"</code>, <code>"mention_spam"</code>, <code>"member_name"</code> or <code>"attachment"</code>),
<code>keywords</code>, <code>regex</code>, <code>allow</code> (lists of text), <code>mentionLimit</code> (number), <code>blockTypes</code> (list of file extensions or whole file names), <code>allowTypes</code> (list of file extensions), <code>fakeImages</code>, <code>skipPastes</code> (true or false), <code>block</code> (true or false), <code>blockMessage</code> (text),
<code>alertChannel</code> (a channel ID), <code>timeout</code> (a length such as <code>"10m"</code>), <code>warn</code>, <code>kick</code>, <code>ban</code> (true or false),
<code>alias</code> (text), <code>exemptRoles</code>, <code>exemptChannels</code> (lists of IDs), <code>newerThan</code> (a length such as <code>"7d"</code>, or empty).</p>
<p><code>id</code> is what makes a rule the same rule after saving: keep it when editing a rule, and leave it out to add a new one. Counts of past offences for steps written in a rule belong to its <code>id</code>.</p>
<form method="post" action="/automod-json"><textarea name="json" rows="20" spellcheck="false" style="font-family:monospace;font-size:13px">${esc(f.json ?? JSON.stringify(rules, null, 2))}</textarea>
<p><button>Save JSON</button></p></form></details>
${'id' in f || 'json' in f ? "<script>document.querySelector('details.card[open]').scrollIntoView()</script>" : ''}`;
  },
  '/custom': (f) => {
    const p = pre();
    const entries = Object.entries(customCommands(R().gid)).sort(([a], [b]) => a.localeCompare(b));
    const rows = entries.map(([name, text]) => `<tr><td><code>${p}${esc(name)}</code></td>
<td><form method="post" action="/custom-save" class="row"><input type="hidden" name="name" value="${esc(name)}">
<textarea name="response" rows="2" maxlength="2000" required>${esc(text)}</textarea><button class="sec" style="flex:0;align-self:start">Save</button></form></td>
<td>${dangerForm('/custom-delete', 'name', name, 'Delete', 'Delete this command?')}</td></tr>`).join('');
    return `<p>A custom command is a fixed piece of text the bot posts when someone types the command. Example: a command named <code>rules</code> makes <code>${p}rules</code> post your rules in that channel. Any member with a role can use them.</p>
<form method="post" action="/custom-save" class="card">
<label>Name: what is typed after <code>${p}</code>. Letters, digits, - and _ only. Using a name that already exists replaces that command.</label><input name="name" value="${esc(f.name)}" required maxlength="32" pattern="[A-Za-z0-9_\-]+" autocomplete="off">
<label>Response: the text the bot posts</label><textarea name="response" rows="3" maxlength="2000" required>${esc(f.response)}</textarea>
<p><button>Add command</button></p></form>
<h2>Commands (${entries.length})</h2>
${rows ? `<table><tr><th>Command</th><th>Response</th><th></th></tr>${rows}</table>` : hint('None yet. Add one above.')}`;
  },
  '/scripts': (f) => {
    const p = pre();
    const entries = Object.entries(customScripts(R().gid)).sort(([a], [b]) => a.localeCompare(b));
    const code = (text) => `<textarea name="code" rows="${Math.min(30, Math.max(6, String(text ?? '').split('\n').length + 1))}" maxlength="20000" required spellcheck="false" style="font-family:monospace;font-size:13px">${esc(text)}</textarea>`;
    const rows = entries.map(([name, text]) => `<details class="card guide"${f.name === name ? ' open' : ''}><summary><code>${p}${esc(name)}</code></summary>
<form method="post" action="/scripts-save"><input type="hidden" name="name" value="${esc(name)}">${code(f.name === name ? f.code : text)}<p><button>Save</button></p></form>
${dangerForm('/scripts-delete', 'name', name, 'Delete', 'Delete this script?')}</details>`).join('');
    const fn = (lua, usage, desc) => `<tr><td><code>${esc(lua)}(${esc(usage.split(' ').slice(/^mal \w+list/.test(usage) ? 2 : 1).join(', '))})</code></td><td>${esc(desc)}</td></tr>`;
    const cmds = [...Object.entries(COMMANDS).map(([, c]) => fn(c.lua, c.usage, c.desc.split(':')[0])),
      fn(LUA_OTHER.help, 'help', 'Help'), fn(LUA_OTHER.to, 'to [user] [subject]', 'Open a ticket (with a member, if given)'), fn(LUA_OTHER.tc, 'tc', 'Close this ticket (opener only)'), fn(LUA_OTHER.tcc, 'tcc [reason]', 'Close this ticket as completed'), fn(LUA_OTHER.tcn, 'tcn [reason]', 'Close this ticket as not planned'), fn(LUA_OTHER.pin, 'pin [name]', 'Pin and rename this ticket'), fn(LUA_OTHER.report, 'report [user] [reason]', 'Report a member, or the message replied to, to staff')].join('');
    return `<p>A custom script is a command written in <a href="https://www.lua.org/manual/5.4/">Lua</a>. Example: a script named <code>hi</code> runs when someone types <code>${p}hi</code>. Any member with a role can run them, and each bot command a script uses checks the permissions of whoever typed it, exactly as if they had typed it themselves: a script can't let a member do what they otherwise couldn't.</p>
<form method="post" action="/scripts-save" class="card">
<label>Name: what is typed after <code>${p}</code>. Letters, digits, - and _ only. Using a name that already exists replaces that script.</label><input name="name" value="${esc(entries.some(([n]) => n === f.name) ? '' : f.name)}" required maxlength="32" pattern="[A-Za-z0-9_\-]+" autocomplete="off">
<label>Lua code</label>${code(entries.some(([n]) => n === f.name) ? '' : f.code ?? 'reply("Hello, " .. author.name .. "!")')}
<p><button>Add script</button></p></form>
<h2>Scripts (${entries.length})</h2>
${rows || hint('None yet. Add one above.')}
<h2>What a script can use</h2>
<p>Values: <code>args</code> (the words typed after the command, a list), <code>text</code> (the same as one string), <code>author</code> (<code>.id</code>, <code>.name</code>), <code>channel</code> (its ID), <code>guild</code> (<code>.id</code>, <code>.name</code>), <code>reply_to</code> (the ID of the user whose message the command replied to, or <code>nil</code>) and <code>prefix</code>. IDs are strings: write them in quotes, as numbers this long lose digits.</p>
<table><tr><th>Function</th><th>What it does</th></tr>
<tr><td><code>reply(text)</code></td><td>Reply to the command message (or post in the channel if it's gone).</td></tr>
<tr><td><code>send(text, [channel])</code></td><td>Post in this channel, or in another channel of this server by ID.</td></tr>
<tr><td><code>print(...)</code></td><td>Post the values in this channel, separated by tabs.</td></tr>
<tr><td><code>dm(user, text)</code></td><td>DM a member of this server.</td></tr>
<tr><td><code>react(emoji)</code></td><td>React to the command message.</td></tr>
<tr><td><code>delete()</code></td><td>Delete the command message.</td></tr>
<tr><td><code>sleep(seconds)</code></td><td>Wait.</td></tr>
<tr><td><code>run(command)</code></td><td>Run any command line, like <code>run("w " .. reply_to .. " spam")</code>. Returns <code>ok, text</code>: whether it worked, and what it posted.</td></tr>
${cmds}</table>
${hint(`Each command function takes the command's arguments in order (see the <a href="/commands">Documentation</a>) and returns <code>ok, text</code> like <code>run</code>, for example <code>local ok = warn(args[1], "Spamming")</code>, or <code>timeout(reply_to, "10m", "Spamming")</code>; add <code>"-s"</code> to run it silently. Their results are posted as usual. A script stops after ${SCRIPT_TIMEOUT_MS / 1000} seconds; files, <code>os.execute</code> and the like are not available. A script can run another with <code>run</code>, up to 3 deep. An error stops the script and is posted as a reply; catch it with <code>pcall</code>.`)}`;
  },
  '/notifications': () => {
    const list = loadNotifications(R().gid);
    const TYPES = NOTIFY_TYPES;
    const rows = [...list].reverse().map((n) => `<tr data-t="${esc(n.type)}"${n.read ? '' : ' style="background:#2a2438"'}><td><time datetime="${esc(n.at)}">${esc(String(n.at).slice(0, 16).replace('T', ' '))} UTC</time>${n.read ? '' : ' <b>new</b>'}</td>
<td>${TYPES[n.type] ?? esc(n.type)}</td><td>${who(n.user)}</td><td>${esc(n.text)}${n.other ? `<br><small>Looks like: ${who(n.other)}</small>` : ''}</td></tr>`).join('');
    return `<p>Things worth a look, checked when someone joins, changes a name or reacts. They are only hints: nothing is done to anyone automatically. To also get them in a staff channel, pick one under Settings › <a href="/moderation">Moderation</a>.</p><ul>
<li><b>Reported by a member:</b> someone used <code>${pre()}report</code> on a message or a member.</li>
<li><b>Possible ban evasion:</b> a name that looks like the name of someone banned here (bans from now on; older bans have no names saved).</li>
<li><b>Possible impersonation:</b> a name that looks like the owner's, a bot's, or a staff member's (Moderate Members or Administrator, or the roles picked under Settings › Moderation). Look-alikes count: <code>M0d</code> = <code>mod</code>, <code>rn</code> = <code>m</code>, accents and symbols are ignored, and one letter may differ in names of 5+ letters.</li>
<li><b>Returning member:</b> someone with warnings, timeouts, kicks or bans in the <a href="/history">history</a> joined again.</li>
<li><b>Possible raid:</b> 10 or more members joined within a minute, or 5 times the usual rate of the last week if that's higher.</li>
<li><b>Reaction spam:</b> someone without a staff permission reacted to 10 or more different messages within a minute, in channels normal members can write in (the role under Settings › Moderation counts as normal).</li></ul>
${rows ? `<select aria-label="Filter by event" onchange="for(const r of document.querySelectorAll('tr[data-t]'))r.hidden=!!this.value&&r.dataset.t!==this.value">
<option value="">All events (${list.length})</option>${Object.entries(TYPES).map(([t, name]) => `<option value="${t}">${name} (${list.filter((n) => n.type === t).length})</option>`).join('')}</select>
<table><tr><th>When</th><th>What</th><th>User</th><th>Details</th></tr>${rows}</table>` : hint('Nothing yet.')}`;
  },
  '/history': () => {
    // Everything for this community, newest first: warnings, notes, and timeouts / kicks / bans / unbans.
    const DID = { t: (a) => `🔇 Timeout (${esc(a.dur)})`, k: () => '👢 Kick', b: (a) => `🔨 Ban${a.dur ? ` (${esc(a.dur)})` : ''}`, ub: () => '✅ Unban', ut: () => '🔊 Timeout removed', ra: (a) => `➕ Role given (${esc(a.roleName)})`, rr: (a) => `➖ Role taken (${esc(a.roleName)})` };
    const rows = [];
    const add = (file, kind, fmt) => {
      for (const [key, list] of Object.entries(readJson(file))) {
        const [g, user] = key.split(':');
        if (g === R().gid) list.forEach((e, i) => rows.push({ kind, key, user, by: e.by, via: e.via, at: String(e.at ?? ''), ...fmt(e, i) }));
      }
    };
    add(WARN_FILE, 'w', (w, i) => ({ what: `⚠️ Warning #${i + 1}`, text: w.reason }));
    add(ACTION_FILE, 'a', (a) => ({ what: DID[a.action]?.(a) ?? esc(a.action), text: a.reason }));
    add(NOTE_FILE, 'n', (n, i) => ({ what: `📝 Note #${i + 1}`, text: n.text }));
    rows.sort((x, y) => y.at.localeCompare(x.at));
    const tr = (r) => `<tr data-s="${esc(`${r.user} ${memberName(R().gid, r.user) ?? ''} ${r.by} ${memberName(R().gid, r.by) ?? ''}`.toLowerCase())}">
<td><time datetime="${esc(r.at)}">${esc(r.at.slice(0, 16).replace('T', ' '))} UTC</time></td><td>${who(r.user)}</td><td>${r.what}</td><td>${esc(r.text)}</td><td>${r.via ? esc(r.via) : who(r.by)}</td></tr>`;
    const count = (k) => rows.filter((r) => r.kind === k).length;
    return `<p>Every moderation action in this community, newest first: ${count('w')} warning(s), ${count('a')} timeout(s), kick(s), ban(s), unban(s) and role change(s), and ${count('n')} private note(s).
They come from commands, aliases, AutoMod, the automatic actions after warnings, and timeouts, kicks, bans, unbans and role changes done in Fluxer itself (while the bot is online). Timeouts, kicks, bans, unbans and role changes are only listed from when the bot started recording them.</p>
${hint(`Warning and note numbers are the ones <code>${pre()}l</code> shows and <code>${pre()}dw</code> / <code>${pre()}dn</code> use. Notes are private: users are never told about them.`)}
<input type="search" placeholder="Filter by user or moderator (name or ID)…" autocomplete="off"
oninput="for(const r of document.querySelectorAll('tr[data-s]'))r.hidden=!r.dataset.s.includes(this.value.toLowerCase())">
${rows.length ? `<table><tr><th>When</th><th>User</th><th>Action</th><th>Reason / note</th><th>By</th></tr>${rows.map(tr).join('')}</table>` : hint('Nothing yet.')}`;
  },
  // Settings pages: each form saves only its own fields. `f` holds rejected input so nothing typed is lost.
  '/settings': () => settingsForm('/settings', `${R().owner ? `<label>Bot token: the secret key the bot logs in with ${config.token ? '(already set; leave empty to keep it)' : '(not set yet)'}</label>
<input name="token" type="password" autocomplete="off" placeholder="${config.token ? '••••••••' : 'Paste bot token'}">` : ''}
<label>Command prefix in this community: the character(s) every command starts with</label><input name="prefix" value="${pre()}" maxlength="5" required>
<label>Roles that can use the bot (optional)</label>
${picker('botRoles', roles(), gc().botRoles, true, 'Anyone with a role')}
${hint('If you pick roles, only members with one of them (and the owner) get any answer from the bot: commands, <code>%help</code>, custom commands and scripts, and the ❓ on unknown commands. Everyone else is ignored, except an opener closing their own ticket. Moderation commands still need their permission on top (Moderate Members, Ban Members…). Pick none and anyone with a role can use it, as before. AutoMod, tickets panels and the other automatic features work for everyone either way.'.replace('%', pre()))}
<label>Comment threads on announcements (optional)</label>
${picker('commentChannels', channels([5]), gc().commentChannels, true, 'None')}
<input type="hidden" name="commentWarnForm" value="1"><label style="display:inline"><input type="checkbox" name="commentWarn" style="width:auto" ${gc().commentWarn !== false ? 'checked' : ''}> Say so in the thread when members can't comment</label>
<label>Lock a comment thread after nobody has posted in it for</label><input name="commentLock" value="${esc(gc().commentLock || '30m')}" maxlength="20" placeholder="30m" autocomplete="off">
<label>Slowmode in comment threads</label><input name="commentSlowmode" value="${esc(gc().commentSlowmode || '10m')}" maxlength="20" placeholder="10m" autocomplete="off">
${hint('A post in one of these announcement channels that mentions a role, @everyone or @here gets a thread called "Comments" under it, so members can reply there. Posts without such a mention get none. If members who can see the channel (@everyone, plus the normal member role under Moderation) lack Send Messages in it, the thread starts with a message saying so (on by default). A thread nobody has posted in for the lock time (30 minutes by default; <code>off</code> for never) is locked and archived, so members can no longer post in it. Staff can reopen it, but unless someone posts it locks again within a minute. The "Hide after inactivity" of each thread is set to the shortest choice Fluxer has that is at least this long (1 hour, 1 day, 3 days or 1 week; 1 week when off), so it is never hidden before it is locked; above a week, a quiet thread may be hidden first and then never locks. Members wait the slowmode between messages in a thread (10 minutes by default; <code>off</code> for none, 6 hours at most; staff with Manage Messages skip it). The bot needs the Create Public Threads permission there.')}
${R().owner ? `<label>New password for this website (leave empty to keep the current one)</label><input type="text" autocomplete="username" value="admin" hidden aria-hidden="true"><input name="password" type="password" autocomplete="new-password">
${config.oauthVerified && config.oauthSecret ? hint('Password login is off, because Fluxer login works (below).') : ''}
<fieldset><legend>Log in with Fluxer</legend>
<p>${!config.oauthSecret ? '⚪ Off: the website asks for the password.' : config.oauthVerified ? '🟢 On: log in with your Fluxer account. Password login is off.' : '🟡 Set up, but nobody has logged in with Fluxer yet, so the password still works too. It turns off after the first Fluxer login.'}</p>
<label>Client secret of the Onyx application ${config.oauthSecret ? '(already set; leave empty to keep it, or type <code>off</code> to go back to the password)' : '(not set yet)'}</label>
<input name="oauthSecret" type="password" autocomplete="off" placeholder="${config.oauthSecret ? '••••••••' : 'Paste client secret'}">
${hint(`To set it up: in Fluxer, open your Onyx application (User Settings › Applications), add <code>${esc(R().selfOrigin)}/callback</code> as a redirect URI (the address this website is opened at, so open it at its public address first), create a client secret and paste it here. Only your Fluxer user ID is read; the login is forgotten by Fluxer right after.`)}
${hint(`Who can log in: the bot's owner on Fluxer${config.ownerName ? ` (<b>${esc(config.ownerName)}</b>)` : ''}, who can change everything, and anyone who owns or has the Administrator permission in a community Onyx is in, who can change only those communities' settings (not the bot token, password or this login). Losing the permission takes away access within a minute.`)}</fieldset>` : ''}`),
  '/moderation': (f) => settingsForm('/moderation', `<label>Default timeout length</label>
<input name="defaultTimeout" value="${esc(f.defaultTimeout ?? (gc().defaultTimeout || '10m'))}" maxlength="20" required>
${hint(`Used when <code>${pre()}t</code> is typed without a length. ${LENGTHS}. For example <code>10m</code>, <code>1h</code> or <code>1h30m</code>.`)}
<label>Messages the bot posts after a kick or ban</label>
<textarea name="kickBanMessages" rows="4" placeholder="{user} was {action} by {mod}: {reason}">${esc(f.kickBanMessages ?? gc().kickBanMessages)}</textarea>
${hint(`One message per line; each time, one line is picked at random. Leave empty for the standard message. These are filled in for you:
<code>{user}</code> the person's name, <code>{reason}</code> the reason, <code>{mod}</code> the moderator's name, <code>{action}</code> the word "kicked" or "banned".`)}
<label>Automatic actions after warnings</label>
<textarea name="autoActions" rows="4" placeholder="3 timeout 10m">${esc(f.autoActions ?? gc().autoActions)}</textarea>
${hint(`One per line: a number of warnings, then what to do: <code>timeout</code> and a length, <code>kick</code>, or <code>ban</code> (add a length, such as <code>ban 7d</code>, for a temporary ban).
Example: <code>3 timeout 10m</code> gives a 10 minute timeout when a user gets their 3rd warning; <code>5 kick</code> kicks at the 5th.
Each line runs once, at the moment a user reaches exactly that number of warnings.`)}
<label>Normal member role (optional)</label>
${picker('purgeRole', roles(), f.purgeRole ?? gc().purgeRole, false, 'None (@everyone only)')}
${hint(`<code>${pre()}p … all</code> and <code>${pre()}pause!</code> only touch the channels a normal member can see, so staff channels are left alone.
A normal member is someone with no role, plus this role if you pick one. Pick the role every regular member has, if your server gives everyone one.`)}
<label>Roles to protect from impersonation (optional)</label>
${picker('impersonationRoles', roles(), f.impersonationRoles ?? gc().impersonationRoles, true, 'Staff (Moderate Members or Administrator)')}
${hint('A member whose name looks like the name of someone with one of these roles gets a 🎭 Possible impersonation <a href="/notifications">notification</a>. The owner and bots are always protected. Pick none to protect everyone with the Moderate Members or Administrator permission, as before. Members with those permissions are never flagged themselves.')}
<fieldset><legend>Role grants</legend>
<label>Roles that may give other roles without Manage Roles (optional)</label>
<textarea name="roleGrants" rows="3" placeholder="Verified Lead: Verified, embed perms">${esc(f.roleGrants ?? gc().roleGrants)}</textarea>
${hint(`One per line: a role, a colon, then the roles its members may give and take with <code>${pre()}ra</code> and <code>${pre()}rr</code>, separated by commas. Roles by name, ID or @mention. Example: <code>Verified Lead: Verified, embed perms</code>.
Those members don't need Manage Roles, and their own role doesn't have to be above the ones they give, but the bot's role does. Only the roles listed for one of their roles: nothing else, and none of the other moderation commands. Members with Manage Roles aren't limited by this.
If <a href="/settings">Roles that can use the bot</a> is set, the giver roles need to be in it too.`)}</fieldset>
<fieldset><legend>Anti-nuke</legend>
<p class="hint">Always on. Anyone except the owner who, within 10 minutes, bans or kicks more than ${limitFor('remove', gc())} members, deletes more than ${limitFor('channel', gc())} channels or more than ${limitFor('role', gc())} roles, or prunes more than ${limitFor('prune', gc())} times, loses every role with a moderation permission (only roles below Onyx's). Bans and kicks through Onyx's commands count for the moderator who typed them.</p>
<div class="row">${[['remove', 'Bans and kicks'], ['channel', 'Channel deletions'], ['role', 'Role deletions'], ['prune', 'Prunes']].map(([k, what]) => `<div><label>${what} allowed</label><input name="${LIMIT_KEYS[k]}" type="number" min="0" max="1000" value="${esc(f[LIMIT_KEYS[k]] ?? gc()[LIMIT_KEYS[k]] ?? '')}" placeholder="${limitFor(k)}"${mayEditNuke() ? '' : ' disabled'}></div>`).join('')}</div>
${hint('How many of each one person may do within 10 minutes before the anti-nuke trips; empty uses the default shown.')}
<label>Whitelist: never stripped, and may change these anti-nuke settings (if they're admins here)</label>
<textarea name="nukeWhitelist" rows="3" placeholder="123456789012345678"${mayEditNuke() ? '' : ' disabled'}>${esc(f.nukeWhitelist ?? gc().nukeWhitelist ?? '')}</textarea>
${hint(`User IDs, one per line.${mayEditNuke() ? '' : ' Only whitelisted admins can change the limits and the whitelist.'}`)}
<label>Alert channel for anti-nuke (optional)</label>
${picker('nukeAlert', channels(TEXT), f.nukeAlert ?? gc().nukeAlert, false, 'None (DM the owner)')}
${hint('Pick a channel the moderators being watched can\'t delete or hide from the rest of staff.')}
<label>Role to mention in the alert (optional)</label>
${picker('nukePing', roles(), f.nukePing ?? gc().nukePing, false, 'The owner')}
${hint('Mentioned at the start of the anti-nuke alert, so its members get notified; without one, the alert mentions the owner. Needs an alert channel above (a DM to the owner mentions nobody). The bot can only mention a role that is mentionable, unless it has the Mention @everyone, @here and All Roles permission.')}</fieldset>
<fieldset><legend>Notifications and reports</legend>
<label>Channel for notifications (optional)</label>
${picker('alertChannel', channels(TEXT), f.alertChannel ?? gc().alertChannel, false, 'None (only on the Notifications page)')}
${hint(`Everything on the <a href="/notifications">Notifications</a> page (possible ban evasion, impersonation, raids…) and members' <code>${pre()}report</code>s are posted there too. Pick a channel only staff can see. Reply to one with a command, such as <code>${pre()}t 1h spam</code>, and it applies to the member it names.`)}</fieldset>
<fieldset><legend>New members</legend>
<label>Roles to give everyone who joins (optional)</label>
${picker('autoRoles', roles(), f.autoRoles ?? gc().autoRoles, true, 'None')}
${hint('Each role must be below the bot\'s highest role, and the bot needs the Manage Roles permission. Bots get none. Anyone with a role can use the custom commands and scripts (unless you limit that under General), so with this on, everyone can.')}
<label>Welcome channel (optional)</label>
${picker('welcomeChannel', channels(TEXT), f.welcomeChannel ?? gc().welcomeChannel, false, 'None (no welcome message)')}
<label>Welcome message</label>
<textarea name="welcomeMessage" rows="3" maxlength="1500" placeholder="Welcome to **{server}**, {user}!">${esc(f.welcomeMessage ?? gc().welcomeMessage)}</textarea>
${hint('<code>{user}</code> mentions them, <code>{name}</code> is their name, <code>{server}</code> this community\'s name and <code>{members}</code> how many members it has. Empty uses the standard message. When more than 10 people join within a minute, the rest get no message, so a raid can\'t flood the channel. Only for joins while the bot is online.')}</fieldset>
<fieldset><legend>Server log</legend>
<label>Channel for deleted and edited messages (optional)</label>
${picker('messageLog', channels(TEXT), f.messageLog ?? gc().messageLog, false, 'None (off)')}
<label>Channel for members joining and leaving (optional)</label>
${picker('memberLog', channels(TEXT), f.memberLog ?? gc().memberLog, false, 'None (off)')}
${hint('Pick channels only staff can see. Messages are logged only from channels a normal member can see (see Normal member role above), so staff channels, tickets and private threads never end up in the log. Bots\' messages and commands are left out. The bot only knows the text of recent messages (about the last 50 in each channel, since it started); older ones are not logged. New lines are posted every 5 seconds.')}</fieldset>
<fieldset><legend>Invite cleanup</legend>
<p class="hint">Always on. Fluxer limits how many invites a community can have, so when it reaches ${INVITE_LIMIT} the bot deletes the least-used invites (the oldest first when they're tied) until there are fewer than ${INVITE_LIMIT}. Checked when the bot starts and whenever someone creates an invite. The bot needs the Manage Server permission.</p>
<label>Invites never to delete</label>
<textarea name="inviteKeep" rows="3" placeholder="https://fluxer.gg/abc123">${esc(f.inviteKeep ?? gc().inviteKeep)}</textarea>
${hint('One per line: an invite link (<code>fluxer.gg/…</code>, <code>fluxer.com/invite/…</code>) or just its code. Codes are case-sensitive.')}</fieldset>
<fieldset><legend>AutoMod: this server's own Fluxer links</legend>
<input type="hidden" name="ownLinksForm" value="1"><label style="display:inline"><input type="checkbox" name="ownLinks" style="width:auto" ${(f.ownLinksForm ? f.ownLinks === 'on' : gc().ownLinks !== false) ? 'checked' : ''}> Always allow Fluxer links to this server</label>
${hint('AutoMod message rules ignore links to this server\'s channels and messages (<code>fluxer.app/channels/…</code> or <code>fluxer.com/channels/…</code>) and invites to this server (<code>fluxer.gg/…</code>, <code>fluxer.app/invite/…</code>, <code>fluxer.com/invite/…</code>), whatever the rule. Invites to other servers are still checked. On by default.')}</fieldset>
<fieldset><legend>AutoMod: tickets</legend>
<input type="hidden" name="automodIgnoreTicketsForm" value="1"><label style="display:inline"><input type="checkbox" name="automodIgnoreTickets" style="width:auto" ${(f.automodIgnoreTicketsForm ? f.automodIgnoreTickets === 'on' : gc().automodIgnoreTickets !== false) ? 'checked' : ''}> Ignore ticket channels</label>
${hint('AutoMod message rules skip messages sent in open tickets, so members can quote or show staff what they are reporting. Member name rules still apply. On by default.')}</fieldset>
<fieldset><legend>Onyx Malguard: malware in repos and attachments</legend>
<input type="hidden" name="repoScanForm" value="1"><label style="display:inline"><input type="checkbox" name="repoScan" style="width:auto" ${(f.repoScanForm ? f.repoScan === 'on' : gc().repoScan) ? 'checked' : ''}> Check the executables and scripts in GitHub, Radicle and listed Git instance (Codeberg…) repo links and attachments (ClamAV, YARA, then VirusTotal), and punish members who post malicious ones</label>
${hint(`For every <code>github.com/owner/repo</code> or <code>codeberg.org/owner/repo</code> (or another listed Git instance) link and Radicle repo (<code>rad:z…</code>, or a link to one) a member posts, the repo's executables (<code>.exe .msi .scr</code>) and script files (<code>.bat .cmd .ps1 .vbs .hta .js .sh .py</code>…), in the repo and in its latest release's downloads, are checked on <a href="https://www.virustotal.com">VirusTotal</a>: looked up by fingerprint, and uploaded if VirusTotal has never seen them (uploaded files are shared with VirusTotal's security partners, so only public repos are checked). Codeberg and Radicle repos are cloned (Radicle from the seed in the link, else seed.radicle.dev), up to 500 MB; Radicle repos have no releases. Up to 100 files per repo, executables first; zip files and files over 100 MB are not checked.
<br>• <b>Malicious</b> (5 or more antivirus engines flag a file): the message is deleted and the member gets the punishment below (by default a 24 hour timeout).
<br>• <b>Dangerous</b> (2 to 4 engines; a file only one engine flags counts as a false positive): the message stays (with a warning under it), staff are alerted, and the member gets the punishment below if one is set (none by default).
<br>Staff are alerted either way and can ban if it was really malware: a few engines often flag real tools such as cheats or mod loaders.
<br>Staff (Moderate Members, Manage Server or Administrator) are never checked. A repo is checked once a day at most, and after that only again when it gets a new push or release (or a week later). A file VirusTotal already checked for another repo in the last week isn't checked again. VirusTotal's free API allows 4 requests a minute per key, so a check can take a few minutes, and the message is up until then. It also allows 500 requests a day and 15,500 a month per key; the bot keeps count for each key, and when they run out it stops checking until the next day (UTC). A clean result doesn't prove a repo is safe.`)}
<label>Punishment for a malicious repo (optional)</label>
<input name="repoScanMalicious" value="${esc(f.repoScanMalicious ?? gc().repoScanMalicious ?? PUNISH_DEFAULT.malicious)}" placeholder="No punishment (only the message is deleted)" autocomplete="off">
<label>Punishment for a dangerous repo (optional)</label>
<input name="repoScanDangerous" value="${esc(f.repoScanDangerous ?? gc().repoScanDangerous ?? PUNISH_DEFAULT.dangerous)}" placeholder="No punishment" autocomplete="off">
${hint('<a href="/commands#actions">Actions</a>, such as <code>timeout 24h Malicious GitHub repo</code> or <code>warn Dangerous GitHub repo; timeout 1d; ban; expires 30d</code>. It gets tougher each time the same member posts another one (counted separately for malicious and dangerous). The repo and the flagged file are added to the reason. Leave it empty for no punishment.')}
<label>Git instances to scan</label>
<input name="repoScanHosts" value="${esc(f.repoScanHosts ?? gc().repoScanHosts ?? GIT_HOSTS_DEFAULT)}" placeholder="None: only GitHub and Radicle" autocomplete="off">
${hint('Forgejo or Gitea sites, separated by commas, such as <code>codeberg.org, git.example.com</code>. Links to repos on them (<code>host/owner/repo</code>) are cloned and checked like Codeberg ones, with their latest release. GitHub and Radicle are always checked. Also used by <code>%mal</code>.'.replace('%', pre()))}
<label>VirusTotal engines to ignore (optional)</label>
<input name="repoScanIgnore" value="${esc(f.repoScanIgnore ?? gc().repoScanIgnore ?? '')}" placeholder="None: every engine counts" autocomplete="off">
${hint('Engine names as VirusTotal shows them, separated by commas, such as <code>Bkav, Jiangmin, MaxSecure</code> (not case-sensitive). Their flags don\'t count towards <b>malicious</b> or <b>dangerous</b> here, or in <code>%mal</code>. Useful for engines that often flag harmless files. Machine-learning detections (such as CrowdStrike, Cylance, SentinelOne, or Microsoft\'s <code>!ml</code>) never count.'.replace('%', pre()))}
<label>Alert channel for Malguard (optional)</label>
${picker('repoScanAlert', channels(TEXT), f.repoScanAlert ?? gc().repoScanAlert, false, 'No alert')}
<label>Role to mention when a repo is malicious (optional)</label>
${picker('repoScanPing', roles(), f.repoScanPing ?? gc().repoScanPing, false, 'No one')}
${hint('Mentioned at the start of the alert for a malicious repo (not a dangerous one), so its members get notified. Only this role is pinged by the alert. Needs an alert channel above. The bot can only mention a role that is mentionable, unless it has the Mention @everyone, @here and All Roles permission.')}
<label>VirusTotal API keys (at least one, required for the scan) ${gc().virustotalKey ? `(${vtKeys(gc().virustotalKey).length} set; leave empty to keep them, start with <code>+</code> to add more, or type <code>clear</code> to remove them all)` : ''}</label>
<input name="virustotalKey" type="password" autocomplete="off" placeholder="${gc().virustotalKey ? '••••••••' : 'from virustotal.com › your profile › API key'}">
${hint('A free account\'s key works. Paste several separated by spaces or commas to raise the limits: each key has its own (4 requests a minute, 500 a day, 15,500 a month), and the bot uses whichever has room. Typing keys replaces the saved ones; start with <code>+</code> (<code>+key1, key2</code>) to add to them. Without a key, nothing is scanned.')}
<label>GitHub token (optional) ${gc().githubToken ? '(set; leave empty to keep it, or type <code>clear</code> to remove it)' : ''}</label>
<input name="githubToken" type="password" autocomplete="off" placeholder="${gc().githubToken ? '••••••••' : 'ghp_… or github_pat_…'}">
${hint('Without one, GitHub allows about 60 requests an hour from this server, enough for about 20 scans. A fine-grained token with no permissions at all (public repos only) is enough.')}</fieldset>`),
  '/aliases': (f) => settingsForm('/aliases', `<p>An alias is a short name for a punishment and its reason. Moderators type the short name instead of the whole thing, so the same offence always gets the same punishment.</p>
${aliasRows(f.actionAliases ?? gc().actionAliases)}
${hint('How to write actions is explained under <a href="/commands#actions">Actions</a>, and how moderators use aliases under <a href="/commands#aliases">Aliases</a>, in the Documentation.')}`),
  '/voice': (f) => settingsForm('/voice', `<label>Join to Create channels</label>
${picker('jtc', channels(VOICE), f.jtc ?? gc().jtc, true, 'None (off)')}
${hint(`Pick one or more voice channels. When a member joins one of them, the bot makes a new voice channel just for that member and moves them into it.
Nobody else can see the new channel until its creator is inside; from then on it has the same permissions as the channel picked here.
It is deleted when its creator leaves (anyone still inside is disconnected) or when it is empty.
The bot needs the Manage Channels and Move Members permissions.`)}`),
  '/tickets': (f) => settingsForm('/tickets', `<label>Category for ticket channels</label>
${picker('ticketCategory', channels(CATEGORY), f.ticketCategory ?? gc().ticketCategory, false, 'None (no category)')}
${hint(`A ticket is a private channel between one member and staff. Members open one by clicking 🎫 on a ticket panel (below), which works for everyone, even members with no role. Staff with the Moderate Members permission can also type <code>${pre()}to</code> (or <code>${pre()}ticket open</code>), optionally followed by a subject; with a user first (<code>${pre()}to @user subject</code>, or as a reply to their message) it opens a ticket with that member instead, which they can close like their own. Inside the ticket, <code>${pre()}tcc [reason]</code> (or <code>${pre()}ticket close completed</code>) closes it as completed and <code>${pre()}tcn [reason]</code> (or <code>${pre()}ticket close notplanned</code>) as not planned, for its opener or staff, DMing the opener that it was closed (with the reason, if given); the close reactions below and closing by itself DM them too. The opener can also just type <code>${pre()}tc</code> (<code>${pre()}ticket close</code>); staff who do are asked which it was.
New tickets are created in the category picked here, named ticket-<i>username</i> after the new-ticket prefix below. "Staff" means every role that has the Moderate Members permission.`)}
<label>Category for pinned tickets</label>
${picker('ticketPinCategory', channels(CATEGORY), f.ticketPinCategory ?? gc().ticketPinCategory, false, 'None (pinning only renames)')}
${hint(`Staff type <code>${pre()}pin</code> inside a ticket to move it here, optionally followed by a new name for it, for example <code>${pre()}pin automod issue, fix later</code>. The ticket stays private and works as before; closing it still deletes it.`)}
<label>Forum for ticket transcripts</label>
${picker('ticketTranscriptForum', channels(FORUM), f.ticketTranscriptForum ?? gc().ticketTranscriptForum, false, 'None (no transcripts)')}
${hint(`When a ticket closes (by <code>${pre()}tcc</code>, <code>${pre()}tcn</code>, <code>${pre()}tc</code>, a close reaction or by itself), the bot first saves it as a new post in this forum channel: named after the ticket, with who opened and closed it, when, and a <code>.txt</code> file of every message (up to 10,000), with links to their attachments. Then every message is posted again in that post through a webhook, under its author's name and picture (about one a second, so a long ticket takes a few minutes). That needs the Manage Webhooks permission in the forum; without it you only get the <code>.txt</code> file.
If the post can't be made, the ticket stays open and the bot says why in it. The bot needs to see the forum and create posts in it; make the forum private to staff, since transcripts contain members' messages. Fluxer allows 1000 open (not archived) threads per community; when that's reached, the bot deletes the forum's oldest open post to make room, which needs the Manage Threads permission there.
Attachments are saved as links only, which may stop working once the ticket channel is deleted.`)}
<fieldset><legend>New and idle tickets</legend>
<label>New-ticket prefix</label><input name="ticketNewPrefix" maxlength="20" value="${esc(f.ticketNewPrefix ?? ticketSetting(gc(), 'ticketNewPrefix'))}" placeholder="Empty: no prefix">
${hint('Put at the start of a new ticket\'s name, and swapped for the answered prefix below as soon as anyone other than the opener writes in it, so staff can see which tickets nobody has answered yet. Fluxer lowercases channel names and drops some symbols. Empty turns it off.')}
<label>Answered-ticket prefix</label><input name="ticketAnsweredPrefix" maxlength="20" value="${esc(f.ticketAnsweredPrefix ?? ticketSetting(gc(), 'ticketAnsweredPrefix'))}" placeholder="Empty: no prefix">
${hint('Put at the start of the name once a ticket is answered. Its transcript post is named without any of these, and gets a forum tag instead: 🟣 Solved (closed as completed), ⚪ Not planned, or 🔴 Closed (closed another way). The bot makes the tags in the transcript forum if they\'re missing. Empty turns it off.<br>Staff can also react with 🚨 on a ticket\'s first message to ask another staff member to take a look: its name then starts with ‼️ until someone writes in it who hadn\'t written in it before (not the opener, and not the staff member who marked it), and then goes back to the answered prefix.')}
<label>Close-as-completed reaction</label><input name="ticketCloseEmoji" maxlength="32" value="${esc(f.ticketCloseEmoji ?? ticketSetting(gc(), 'ticketCloseEmoji'))}" placeholder="Empty: no close reaction">
<label>Close-as-not-planned reaction</label><input name="ticketNotPlannedEmoji" maxlength="32" value="${esc(f.ticketNotPlannedEmoji ?? ticketSetting(gc(), 'ticketNotPlannedEmoji'))}" placeholder="Empty: no not-planned reaction">
${hint('Standard emojis the bot reacts with on a new ticket\'s first message. When the opener or a staff member clicks one, the ticket closes as <b>completed</b> (the first) or <b>not planned</b> (the second), which is written in its transcript. Empty turns that one off.')}
<div class="row"><div><label>Close if nobody writes in a new ticket within</label><input name="ticketSilentClose" maxlength="20" value="${esc(f.ticketSilentClose ?? ticketSetting(gc(), 'ticketSilentClose'))}" placeholder="off"></div>
<div><label>Close a ticket nobody has written in for</label><input name="ticketIdleClose" maxlength="20" value="${esc(f.ticketIdleClose ?? ticketSetting(gc(), 'ticketIdleClose'))}" placeholder="off"></div></div>
${hint(`${LENGTHS}, for example <code>10m</code> or <code>3d</code>; empty or <code>off</code> turns it off. Any message from a person counts (the opener's too), not the bot's. Closing deletes the ticket, with no warning, like <code>${pre()}tc</code>. The bot checks once a minute.`)}
<input type="hidden" name="ticketPinnedCloseForm" value="1"><label style="display:inline"><input type="checkbox" name="ticketPinnedClose" style="width:auto" ${(f.ticketPinnedCloseForm ? f.ticketPinnedClose === 'on' : gc().ticketPinnedClose === true) ? 'checked' : ''}> Pinned tickets close themselves too</label></fieldset>`)
+ `<h2>Ticket panel</h2>
<form method="post" action="/ticket-panel"><input type="hidden" name="guild" value="${esc(R().gid)}">
<label>Channel</label>${picker('channel', channels(TEXT), f.channel, false, 'Pick a channel')}
<label>Title</label><input name="title" value="${esc(f.title ?? '🎫 Support tickets')}" maxlength="256">
<label>Text</label><textarea name="description" rows="3" maxlength="4000">${esc(f.description ?? 'React with 🎫 to open a private ticket with staff.')}</textarea>
${hint(`Posts a message with a 🎫 reaction. Anyone who clicks it gets a ticket, even members with no role; the bot then removes their reaction so the panel can be used again, which needs the Manage Messages permission. Send as many panels as you like; deleting one in Fluxer turns it off.`)}
<p><button>Send panel</button></p></form>`,
  '/reactionroles': (f) => `<form method="post" action="/reaction-panel"><input type="hidden" name="guild" value="${esc(R().gid)}">
<label>Channel</label>${picker('channel', channels(TEXT), f.channel, false, 'Pick a channel')}
<label>Title</label><input name="title" value="${esc(f.title ?? '🎭 Pick your roles')}" maxlength="256">
<label>Text (optional)</label><textarea name="description" rows="2" maxlength="2000">${esc(f.description ?? 'React to get a role; remove your reaction to lose it.')}</textarea>
<label>Reactions</label><textarea name="lines" rows="5" placeholder="🎮 Gamer\n🎨 Artist\n<:onyx:123456789012345678> Onyx fan">${esc(f.lines ?? '')}</textarea>
${hint('One per line: an emoji, a space, then the role (its name, ID or @mention). Server emojis are written <code>&lt;:name:id&gt;</code>. Up to 20.')}
${hint('Posts a message listing the roles, with the bot\'s reactions on it. Anyone who reacts gets that role, and loses it when they remove their reaction. Each role must be below the bot\'s highest role, and the bot needs the Manage Roles permission. Send as many panels as you like; deleting one in Fluxer turns it off. Members who already reacted keep their role.')}
<p><button>Send panel</button></p></form>`,
};

/** `ok`: the message reports success (shown after a redirect); otherwise it is an error and `f` refills the form. */
function page(path, msg = '', f = {}, sent = null, ok = false) {
  const loadForm = (ch, id, label) => `<form method="post" action="/load" style="display:inline"><input type="hidden" name="channel" value="${esc(ch)}">
<input type="hidden" name="ref" value="${esc(id)}"><button>${label}</button></form>`;
  const dot = { online: '#2a2', connecting: '#c90', error: '#c22' }[status.state] ?? '#888';
  const unread = path === '/notifications' ? 0 : loadNotifications(R().gid).filter((n) => !n.read).length; // that page marks them read
  const nav = Object.entries(PAGES).map(([href, name]) => (href === SETTINGS_PAGES[0] ? '<div class="navh">Settings</div>' : '')
    + `<a href="${href}"${href === path ? ' class="on"' : ''}>${name}${href === '/notifications' && unread ? ` <b>${unread}</b>` : ''}</a>`).join('');
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${PAGES[path]} · Onyx</title><link rel="icon" type="image/svg+xml" href="/logo-icon.svg"><style>
:root{--bg:#131317;--panel:#1b1b21;--panel2:#22222a;--line:#2e2e37;--text:#e2e2e8;--muted:#9a9aa6;--accent:#6d78f7;color-scheme:dark;accent-color:var(--accent)}
body{font:15px/1.5 system-ui,sans-serif;margin:0;background:var(--bg);color:var(--text);display:flex;min-height:100vh}
nav{width:220px;flex:none;background:#0e0e11;border-right:1px solid var(--line);padding:1em 0;position:sticky;top:0;height:100vh;box-sizing:border-box;display:flex;flex-direction:column}
nav .links{flex:1;overflow-y:auto;display:flex;flex-direction:column}
nav h1{font-size:1.25em;margin:0 0 1em;padding:0 1em;display:flex;align-items:center;gap:.5em}
nav h1 img{height:1.5em}nav h1 i{width:.6em;height:.6em;border-radius:50%;background:${dot};box-shadow:0 0 0 3px #ffffff10}
.navh{padding:1.1em 1.2em .3em;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.08em;color:#6b6b78}
nav a{display:block;margin:1px .6em;padding:.45em .7em;color:#a8a8b3;text-decoration:none;border-radius:6px}
nav a:hover{background:#1d1d24;color:#fff}nav a.on{color:#fff;background:#262a4a;box-shadow:inset 3px 0 var(--accent)}
nav a b{background:#d33;color:#fff;border-radius:1em;padding:0 .5em;font-size:12px;float:right}
nav .who{margin-top:auto;padding:1em 1.2em 0;border-top:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;gap:.5em}
main{flex:1;min-width:0;max-width:960px;margin:0 auto;padding:1.5em 2.5em 4em;overflow-wrap:break-word}.menu{display:none}
main>h1{font-size:1.8em;margin:.2em 0 .8em}h2{font-size:1.25em;margin:2em 0 .6em;padding-top:1em;border-top:1px solid var(--line)}main>h1+h2,main>h1+.msg+h2{border-top:0;padding-top:0;margin-top:0}
h3{font-size:1em;margin:1.4em 0 .3em}a{color:#9fb0ff}
input,textarea,select{padding:.55em .7em;font:inherit;width:100%;box-sizing:border-box;background:#101014;color:var(--text);border:1px solid #3a3a45;border-radius:6px;transition:border-color .15s,box-shadow .15s}
input:hover,textarea:hover,select:hover{border-color:#4c4c5a}input:focus,textarea:focus,select:focus{outline:0;border-color:var(--accent);box-shadow:0 0 0 3px #6d78f740}
input[type=checkbox],input[type=radio]{width:auto;box-shadow:none;margin-right:.4em}input[type=color]{padding:.2em;height:2.5em}textarea{resize:vertical}
::placeholder{color:#6a6a76}
button{padding:.55em 1.1em;cursor:pointer;font:inherit;font-weight:500;background:var(--accent);color:#fff;border:1px solid transparent;border-radius:6px;transition:filter .15s}
button:hover{filter:brightness(1.12)}button:active{filter:brightness(.95)}button.sec{background:var(--panel2);color:var(--text);border-color:#3a3a45}button.danger{background:#2a1c20;color:#ff9a9a;border-color:#6a3036}
:focus-visible{outline:2px solid #8b93ff;outline-offset:2px}
form:has([name=type] [value=mention_spam]:checked) .only-kw,form:has([name=type] [value=mention_spam]:checked) .only-mn,form:has([name=type] [value=keyword]:checked) .only-ms,form:has([name=type] [value=keyword]:checked) .only-mn,form:has([name=type] [value=member_name]:checked) .only-ms,form:has([name=type] [value=member_name]:checked) .only-msg,form:has([name=type] [value=attachment]:checked) .only-kw,form:has([name=type] [value=attachment]:checked) .only-ms,form:has([name=type] [value=attachment]:checked) .only-mn,form:not(:has([name=type] [value=attachment]:checked)) .only-at{display:none}
.picker{position:relative}.picker summary{padding:.55em .7em;background:#101014;border:1px solid #3a3a45;border-radius:6px;cursor:pointer;list-style:none;min-height:1.2em}
.picker[open] summary{border-radius:6px 6px 0 0;border-color:var(--accent)}.picker summary::after{content:'▾';float:right;color:#888}
.picker .opts{max-height:16em;overflow:auto;border:1px solid #3a3a45;border-top:0;background:#16161b;border-radius:0 0 6px 6px}.picker input[type=search]{margin-top:.3em}
.pick{display:block;margin:0;padding:.35em .6em;cursor:pointer}.pick:hover{background:#26262e}.pick small{color:#777}.dot{display:inline-block;width:.75em;height:.75em;border-radius:50%;margin-right:.4em;vertical-align:-.05em}
.guide{margin:.6em 0}.guide summary{cursor:pointer;padding:.5em 0;font-weight:600}
label{display:block;margin:1.1em 0 .35em;font-weight:500}label:has(>input[type=checkbox]),label:has(>input[type=radio]){font-weight:normal}
code{background:#ffffff0d;padding:.1em .35em;border-radius:4px;font-size:.92em}
table{width:100%;border-collapse:collapse;font-size:13.5px}td,th{border-bottom:1px solid var(--line);padding:.55em .6em;text-align:left;vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.04em;position:sticky;top:0;background:var(--bg)}tbody tr:hover{background:#ffffff06}
.hint{color:var(--muted);font-size:13px;margin:.35em 0 .9em}
.msg{background:#183526;border:1px solid #2b6a46;padding:.7em 1em;border-radius:8px;position:sticky;top:.8em;z-index:3;box-shadow:0 6px 20px #0008}.msg.err{background:#3d1d21;border-color:#7a343b}
.row{display:flex;gap:1em}.row>*{flex:1}.card{background:var(--panel);border:1px solid var(--line);padding:.6em 1.2em 1.2em;border-radius:10px}
fieldset{border:1px solid var(--line);background:var(--panel);border-radius:10px;margin:1.2em 0 0;padding:.4em 1.2em 1.2em;min-width:0}legend{font-weight:600;padding:0 .4em}
form[data-guard]>p:last-child{position:sticky;bottom:0;z-index:2;margin:1.2em 0 0;padding:.8em 0;background:var(--bg);border-top:1px solid var(--line);display:flex;align-items:center;gap:.6em}
.dirty form[data-guard]>p:last-child::before{content:'● Unsaved changes';color:#f5c26b;font-size:13px;order:9}
.filter{max-width:22em;margin:0 0 .8em}.card form[data-guard]>p:last-child,fieldset form[data-guard]>p:last-child{background:var(--panel)}
@view-transition{navigation:auto}nav{view-transition-name:nav}main{view-transition-name:main;animation:.25s ease-out both vt-in}
/* main animates itself (works without view transitions, e.g. Firefox); the transition only adds the old page's exit */
::view-transition-old(main){animation:.15s ease-in both vt-out}::view-transition-new(main){animation:none}
@keyframes vt-out{to{opacity:0;transform:translateY(-6px)}}@keyframes vt-in{from{opacity:0;transform:translateY(10px)}}
@media(prefers-reduced-motion:reduce){::view-transition-group(*),::view-transition-old(*),::view-transition-new(*),main{animation:none}}
@media(max-width:800px){body{flex-direction:column}nav{width:auto;height:auto;position:static;padding:.6em 0;border-right:0;border-bottom:1px solid var(--line)}nav h1{margin:0}nav .who{margin-top:.5em}nav .menu{display:block;margin-left:auto;font-size:14px;padding:.4em .9em}nav:not(.open) .links{display:none}nav a{padding:.75em .8em}main{padding:.8em 1em 3em}main>h1{font-size:1.5em}.row{flex-direction:column;gap:0}input,textarea,select{font-size:16px}table{display:block;overflow-x:auto}th{position:static}.msg{top:0}}
</style></head><body>
<nav><h1><img src="/logo-icon.svg" alt="">Onyx<i title="${esc(status.state)}"></i><button type="button" class="menu sec" aria-expanded="false" onclick="this.setAttribute('aria-expanded',this.closest('nav').classList.toggle('open'))">☰ Menu</button></h1><div class="links">
<label for="community" class="navh" style="margin:0">Community</label><div style="padding:0 1em .5em"><select id="community" onchange="document.cookie='onyx_g='+this.value+';path=/;max-age=31536000;samesite=lax';location.reload()">
${communities().map((g) => `<option value="${esc(g.id)}" ${g.id === R().gid ? 'selected' : ''}>${esc(g.name)}</option>`).join('') || '<option>None (bot offline)</option>'}</select></div>${nav}
${R().viewer ? `<form method="post" action="/logout" class="who"><small style="color:#999">${esc(R().viewer.name)}</small> <button class="sec" style="padding:.25em .7em">Log out</button></form>` : ''}</div></nav>
<main><h1>${PAGES[path]}${COMMUNITY_PAGES.includes(path) && R().gid ? ` <small style="color:#888;font-weight:normal">· ${esc(communities().find((g) => g.id === R().gid)?.name)}</small>` : ''}</h1>
${msg ? `<p class="msg${ok ? '' : ' err'}" role="${ok ? 'status' : 'alert'}">${esc(msg)} ${sent ? loadForm(sent.channel, sent.id, 'Edit it') : ''}</p>` : ''}
${sections[path](f)}
</main><script>
// Warn before leaving a long form with unsaved edits.
let dirty=false
const setDirty=(v)=>{dirty=v;document.body.classList.toggle('dirty',v)}
addEventListener('input',(e)=>{if(e.target.closest('form[data-guard]'))setDirty(true)})
addEventListener('submit',(e)=>{if(!e.defaultPrevented)setDirty(false);e.target.querySelector('[name=guild]')||e.target.append(Object.assign(document.createElement('input'),{type:'hidden',name:'guild',value:${JSON.stringify(R().gid)}}))})
addEventListener('beforeunload',(e)=>{if(dirty)e.preventDefault()})
addEventListener('click',(e)=>{
  if(e.target.closest('form[data-guard] button[type=button]'))setDirty(true)
  // Pickers close on a click outside, and single-choice ones once a choice is clicked (e.detail: not while arrowing with the keyboard).
  for(const p of document.querySelectorAll('details.picker[open]'))if(!p.contains(e.target)||(e.detail&&e.target.closest('.pick')?.querySelector('[type=radio]')))setTimeout(()=>{p.open=false})
})
// Ctrl/Cmd+S saves the form being edited.
addEventListener('keydown',(e)=>{if((e.ctrlKey||e.metaKey)&&e.key==='s'){const f=document.activeElement?.closest('form[data-guard]')||document.querySelector('form[data-guard]');if(f){e.preventDefault();f.requestSubmit()}}})
// Long tables get a filter box.
for(const t of document.querySelectorAll('main table')){const rows=[...t.querySelectorAll('tr:has(td)')];if(rows.length<10)continue
  const i=Object.assign(document.createElement('input'),{type:'search',className:'filter',placeholder:'Filter '+rows.length+' rows…'});i.setAttribute('aria-label','Filter table')
  i.oninput=()=>{const q=i.value.toLowerCase();for(const r of rows)r.hidden=!r.textContent.toLowerCase().includes(q)};t.before(i)}
for(const t of document.querySelectorAll('time')){const d=new Date(t.dateTime);if(!isNaN(d))t.textContent=d.toLocaleString([],{dateStyle:'medium',timeStyle:'short'})}
</script></body></html>`;
}

async function body(req) {
  let data = '';
  for await (const chunk of req) if ((data += chunk).length > 1e5) throw new Error('too large');
  const f = {};
  // Repeated keys (picker checkboxes) are joined with commas; empty ones (the picker's always-sent blank) are skipped.
  const params = new URLSearchParams(data);
  for (const [k, v] of params) f[k] = k in f ? [f[k], v].filter(Boolean).join(',') : v;
  for (const k of ['aliasName', 'aliasScript']) f[k] = params.getAll(k); // rows: commas in a script must survive
  return f;
}

const flashes = new Map(); // viewer -> the message to show after a redirect
createServer((req, res) => store.run({ gid: '', viewer: null, owner: false, allowed: [], selfOrigin: '' }, () => serve(req, res)))
  .listen(PORT, HOST, () => console.log(`Web UI on http://${HOST}:${PORT}`));
async function serve(req, res) {
  // Public now: no framing (clickjacking), no MIME sniffing, no addresses with codes leaking to other sites.
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'same-origin');
  if (req.method === 'GET' && req.url === '/logo-icon.svg') { // the login page shows it too
    res.writeHead(200, { 'Content-Type': 'image/svg+xml', 'Cache-Control': 'max-age=86400' });
    return res.end(LOGO);
  }
  const secure = String(req.headers['x-forwarded-proto'] ?? '').split(',')[0].trim() === 'https'; // behind an HTTPS proxy
  R().selfOrigin = `${secure ? 'https' : 'http'}://${req.headers.host}`;
  const path = (() => { try { return new URL(req.url, 'http://x').pathname; } catch { return ''; } })();
  const oauth = Boolean(config.oauthSecret), password = !oauth || !config.oauthVerified;
  const html = (code, body, headers = {}) => { res.writeHead(code, { 'Content-Type': 'text/html; charset=utf-8', ...headers }); res.end(body); };
  // Same-origin POSTs only (CSRF): "null" or garbage (sandboxed iframes) is refused, not thrown.
  const origin = req.headers.origin, site = req.headers['sec-fetch-site'];
  const host = (() => { try { return new URL(origin).host; } catch { return null; } })();
  if (req.method === 'POST' && ((origin && host !== req.headers.host) || (site && !['same-origin', 'none'].includes(site)))) { res.writeHead(403); return res.end('Bad origin'); }
  if (path === '/logout' && req.method === 'POST') return html(303, '', { Location: '/', 'Set-Cookie': setCookie('onyx_session', '', 0, secure) });
  if (path === '/password' && req.method === 'POST' && password) {
    const ip = req.socket.remoteAddress ?? '', now = Date.now(), recent = (failures.get(ip) ?? []).filter((t) => now - t < FAIL_MS);
    if (recent.length >= FAIL_MAX) return html(429, loginPage('Too many wrong passwords. Try again in 15 minutes.', password, oauth));
    const typed = await body(req).then((f) => f.password ?? '', () => '');
    if (!rightPassword(typed)) {
      if (failures.size > 1000) for (const [k, l] of failures) if (now - l.at(-1) >= FAIL_MS) failures.delete(k);
      failures.set(ip, [...recent, now]); return html(401, loginPage('Wrong password.', password, oauth)); }
    failures.delete(ip);
    return html(303, '', { Location: '/', 'Set-Cookie': setCookie('onyx_session', seal(config.sessionSecret, { pw: pwTag(), name: 'password login', exp: now + SESSION_MS }), SESSION_MS, secure) });
  }
  if (oauth && req.method === 'GET' && (path === '/login' || path === '/callback')) {
    const a = await appInfo();
    if (!a) return html(503, loginPage("Can't reach Fluxer to log in right now (or the bot token isn't set). Try again in a minute.", password, oauth));
    const login = { clientId: a.id, clientSecret: config.oauthSecret, redirectUri: `${R().selfOrigin}/callback` };
    if (path === '/login') {
      // Fluxer refuses an address not registered for the app; say which one to add here instead of on Fluxer's error page.
      const known = (await appInfo(true))?.redirectUris ?? a.redirectUris;
      if (known && !known.includes(login.redirectUri)) return html(400, loginPage(`Fluxer login isn't set up for this address yet. In Fluxer, open the Onyx application (User Settings › Applications) and add ${login.redirectUri} as a redirect URI, exactly like that, then try again. ${known.length ? `Registered now: ${known.join(', ')}. Open the site at that address instead, or add this one too.` : 'No redirect URI is registered yet.'}`, password, oauth));
      const { url, pending } = startLogin(config.sessionSecret, login);
      return html(302, '', { Location: url, 'Set-Cookie': setCookie('onyx_login', pending, 600e3, secure) });
    }
    const forget = setCookie('onyx_login', '', 0, secure); // single use
    try {
      const u = await finishLogin(config.sessionSecret, cookies(req).onyx_login, new URL(req.url, 'http://x').searchParams, login);
      if (!(await isOwner(u.id)) && !(await adminGuilds(u.id)).length) return html(403, loginPage(`Your Fluxer account ${u.name} (${u.id}) can't manage Onyx: you need to own, or have the Administrator permission in, a community Onyx is in${status.state === 'online' ? '' : ' (and the bot is offline right now, so it can\'t check; try again later)'}.`, password, oauth), { 'Set-Cookie': forget });
      if (!config.oauthVerified) { config.oauthVerified = true; writeJson(CONFIG_FILE, config); } // it works: password login off from now on
      return html(303, '', { Location: '/', 'Set-Cookie': [forget, setCookie('onyx_session', seal(config.sessionSecret, { uid: u.id, name: u.name, exp: Date.now() + SESSION_MS }), SESSION_MS, secure)] });
    } catch (e) {
      console.error(`web login: ${e.message}`);
      return html(400, loginPage(e.message, password, oauth), { 'Set-Cookie': forget });
    }
  }
  // Logged in: a valid session of the owner or a community admin (checked again each request), or the password while it's on.
  const sess = unseal(config.sessionSecret, cookies(req).onyx_session);
  if (sess?.pw) { if (password && sess.pw === pwTag()) Object.assign(R(), { viewer: sess, owner: true }); } // the password: still on and unchanged
  else if (sess && (await isOwner(sess.uid))) Object.assign(R(), { viewer: sess, owner: true });
  else if (sess && (R().allowed = await adminGuilds(sess.uid)).length) R().viewer = sess;
  if (!R().viewer) {
    if (req.method !== 'GET') { res.writeHead(401); return res.end('Login required'); }
    return html(200, loginPage('', password, oauth));
  }
  const send = (html) => {
    // gzip: the history page is ~85 KB of HTML, a fraction of that compressed (slow connections, phones).
    const gz = /\bgzip\b/.test(req.headers['accept-encoding'] ?? '');
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', ...(gz ? { 'Content-Encoding': 'gzip', Vary: 'Accept-Encoding' } : {}) });
    res.end(gz ? gzipSync(html) : html);
  };
  // After a successful POST the browser is redirected here, so a refresh never repeats the action.
  const me = R().viewer.uid ?? '';
  const done = (path, msg, sent = null) => { flashes.set(me, { path, msg, sent }); res.writeHead(303, { Location: path }); res.end(); };
  // The last community picked: the cookie (per browser), else the one saved in config.json (survives cleared cookies).
  // While the bot is still connecting its list is incomplete, so keep the remembered one instead of jumping to the first.
  const pickGuild = (id) => { const all = communities(); R().gid = all.find((g) => g.id === id)?.id ?? ((R().owner && status.state !== 'online' && id) || all[0]?.id || ''); };
  const cookie = (n) => new RegExp(`(?:^|;\\s*)${n}=(\\d+)`).exec(req.headers.cookie ?? '')?.[1];
  pickGuild(cookie('onyx_g') ?? cookie('g') ?? config.webGuild); // g: the old cookie name
  if (R().owner && R().gid && R().gid !== config.webGuild && status.state === 'online') { config.webGuild = R().gid; writeJson(CONFIG_FILE, config); }
  if (req.method === 'GET' && req.url === '/warnings') { res.writeHead(301, { Location: '/history' }); return res.end(); } // old bookmarks
  if (req.method === 'GET' && PAGES[req.url]) {
    const fl = flashes.get(me)?.path === req.url ? flashes.get(me) : null;
    if (fl) flashes.delete(me);
    let html = page(req.url, fl?.msg, {}, fl?.sent, true);
    fetchMissingNames().catch((e) => console.error(e)); // unknown usernames: looked up in the background, shown from the next load
    if (req.url === '/notifications') { const l = loadNotifications(R().gid); if (l.some((n) => !n.read)) saveNotifications(R().gid, l.map((n) => ({ ...n, read: true }))); } // seen now
    return send(html);
  }
  if (req.method !== 'POST') { res.writeHead(404); return res.end(); }


  try {
    const f = await body(req);
    if (f.guild) R().gid = communities().some((g) => g.id === f.guild) ? f.guild : ''; // the community the form was shown for, even if another tab switched since
    if (!R().gid && /^\/(automod|custom|scripts)-/.test(req.url)) return send(page(req.url.match(/^\/[a-z]+/)[0], `Not saved. ${NO_COMMUNITY}`, f));
    if (req.url === '/save') {
      const back = SETTINGS_PAGES.includes(f.page) ? f.page : '/settings';
      const fail = (msg) => send(page(back, `Not saved. ${msg}`, f));
      if (f.aliasRows) { // the Aliases page: rows -> lines
        const { text: t, error } = aliasesFromRows(f.aliasName, f.aliasScript);
        f.actionAliases = error ? f.aliasName.map((n, i) => `${n} = ${f.aliasScript[i] ?? ''}`).join('\n') : t; // a rejected save shows the rows again
        if (error) return fail(error);
      }
      if (!R().gid && (back !== '/settings' || !R().owner)) return fail(NO_COMMUNITY); // General still saves the token without one
      if ('defaultTimeout' in f && f.defaultTimeout.trim() && !parseDuration(f.defaultTimeout.trim())) return fail('Default timeout must be a duration like 10m, 1h or 1h30m.');
      if (f.purgeRole?.trim() && !/^\d{15,}$/.test(f.purgeRole.trim())) return fail('Normal member role must be a role ID (digits), or blank.');
      if (f.nukeAlert?.trim() && !/^\d{15,}$/.test(f.nukeAlert.trim())) return fail('Anti-nuke alert channel must be a channel ID (digits), or blank.');
      for (const [k, what] of [['alertChannel', 'notifications'], ['welcomeChannel', 'the welcome message'], ['messageLog', 'deleted and edited messages'], ['memberLog', 'members joining and leaving']]) if (f[k]?.trim() && !/^\d{15,}$/.test(f[k].trim())) return fail(`Channel for ${what} must be a channel ID (digits), or blank.`);
      if (f.nukePing?.trim() && !/^\d{15,}$/.test(f.nukePing.trim())) return fail('Anti-nuke role to mention must be a role ID (digits), or blank.');
      if ([...Object.values(LIMIT_KEYS), 'nukeWhitelist'].some((k) => k in f) && !mayEditNuke()) return fail('Only whitelisted admins can change the anti-nuke limits and whitelist.');
      if (f.nukeWhitelist?.trim() && !/^(\s*\d{15,}\s*)+$/.test(f.nukeWhitelist)) return fail('Anti-nuke whitelist: user IDs (digits) only, one per line.');
      if (Object.values(LIMIT_KEYS).some((k) => f[k]?.trim() && !/^\d{1,4}$/.test(f[k].trim()))) return fail('Anti-nuke limits must be whole numbers (0 to 9999), or blank for the default.');
      if (f.roleGrants?.trim() && roles().length) { // checked against the community's roles, when the bot is online to list them
        const { errors } = parseGrants({ id: R().gid, roles: new Map(roles().map((r) => [r.id, { ...r, position: r.pos }])) }, f.roleGrants);
        if (errors.length) return fail(`Role grants: ${errors.join(' | ')}.`);
      }
      if (f.repoScanAlert?.trim() && !/^\d{15,}$/.test(f.repoScanAlert.trim())) return fail('Malguard alert channel must be a channel ID (digits), or blank.');
      if (f.repoScanPing?.trim() && !/^\d{15,}$/.test(f.repoScanPing.trim())) return fail('Malguard role to mention must be a role ID (digits), or blank.');
      if ((f.repoScanHosts ?? '').length > 1000) return fail('Git instances to scan: too long (1000 characters at most).');
      if ((f.repoScanIgnore ?? '').length > 1000) return fail('VirusTotal engines to ignore: too long (1000 characters at most).');
      for (const [k, what] of [['repoScanMalicious', 'malicious'], ['repoScanDangerous', 'dangerous']]) { const e = badPunishScript(f[k]); if (e) return fail(`Punishment for a ${what} repo: ${e}`); }
      if (f.commentLock?.trim() && !/^(off|0)$/i.test(f.commentLock.trim()) && !parseDuration(f.commentLock.trim())) return fail('Lock a comment thread after: write a length like 30m, 2h or 1d, or off.');
      if (f.commentSlowmode?.trim() && parseSlow(f.commentSlowmode.trim()) === null) return fail('Slowmode in comment threads: write a length like 30s, 10m or 1h (6h at most), or off.');
      for (const [k, what] of [['ticketSilentClose', 'Close if nobody writes'], ['ticketIdleClose', 'Close a ticket nobody has written in']]) {
        const v = f[k]?.trim();
        if (v && !/^(off|0)$/i.test(v) && !parseDuration(v)) return fail(`${what}: write a length like 10m, 1h or 3d, or leave it empty (off).`);
      }
      for (const [k, what, eg] of [['ticketCloseEmoji', 'Close-as-completed', '✅'], ['ticketNotPlannedEmoji', 'Close-as-not-planned', '❌']]) if (f[k]?.trim() && /[\s<>:]/.test(f[k].trim())) return fail(`${what} reaction: one standard emoji, such as ${eg} (server emojis are not supported).`);
      if (f.ticketCloseEmoji?.trim() && f.ticketCloseEmoji.trim() === f.ticketNotPlannedEmoji?.trim()) return fail('The two close reactions must be different emojis.');
      const bad = parseAutoActions(f.autoActions).errors;
      if (bad.length) return fail(`Bad automatic action line(s): ${bad.join(' | ')}. Each line is a number of warnings and an action, e.g. "3 timeout 10m", "5 kick", "7 ban 7d", "9 ban".`);
      const badAction = parseActionAliases(f.actionAliases).errors;
      if (badAction.length) return fail(`Bad alias(es): ${badAction.join(' | ')}. Actions are an action and a reason, e.g. "timeout 10m Spamming" or "warn Breaking the rules", optionally with later steps: "timeout 10m Spamming; timeout 1d; ban; expires 30d".`);
      if (R().owner && f.token?.trim()) config.token = f.token.trim();
      if (R().owner && f.password) config.password = f.password;
      if (R().owner && f.oauthSecret?.trim()) {
        if (f.oauthSecret.trim().toLowerCase() === 'off') { delete config.oauthSecret; delete config.oauthVerified; }
        else Object.assign(config, { oauthSecret: f.oauthSecret.trim(), oauthVerified: false }); // a new secret: the password works again until it's proven
      }
      if (R().gid) {
        const g = (config.guilds[R().gid] ??= {});
        if (f.prefix?.trim()) g.prefix = f.prefix.trim();
        for (const k of ['jtc', 'ticketCategory', 'ticketPinCategory', 'ticketTranscriptForum', 'ticketNewPrefix', 'ticketAnsweredPrefix', 'ticketCloseEmoji', 'ticketNotPlannedEmoji', 'ticketSilentClose', 'ticketIdleClose', 'kickBanMessages', 'autoActions', 'actionAliases', 'purgeRole', 'repoScanAlert', 'repoScanPing', 'repoScanMalicious', 'repoScanDangerous', 'repoScanIgnore', 'repoScanHosts', 'nukeAlert', 'nukePing', ...Object.values(LIMIT_KEYS), 'nukeWhitelist', 'inviteKeep', 'botRoles', 'roleGrants', 'impersonationRoles', 'commentChannels', 'commentSlowmode', 'commentLock', 'messageLog', 'memberLog', 'alertChannel', 'autoRoles', 'welcomeChannel', 'welcomeMessage']) if (k in f) g[k] = f[k].trim(); // only fields on the submitted page
        if (f.repoScanForm) g.repoScan = f.repoScan === 'on'; // a checkbox: absent when unticked
        if (f.ownLinksForm) g.ownLinks = f.ownLinks === 'on';
        if (f.automodIgnoreTicketsForm) g.automodIgnoreTickets = f.automodIgnoreTickets === 'on';
        if (f.commentWarnForm) g.commentWarn = f.commentWarn === 'on';
        if (f.ticketPinnedCloseForm) g.ticketPinnedClose = f.ticketPinnedClose === 'on';
        const vtBefore = g.virustotalKey ?? '';
        for (const k of ['githubToken', 'virustotalKey']) if (f[k]?.trim()) { if (f[k].trim() === 'clear') delete g[k]; else g[k] = f[k].trim(); } // secrets: empty keeps them
        // VirusTotal: several keys, one string; "+key" adds to the saved ones instead of replacing them.
        if (g.virustotalKey) g.virustotalKey = vtKeys(g.virustotalKey.startsWith('+') ? `${vtBefore} ${g.virustotalKey.slice(1)}` : g.virustotalKey).join(' ');
        if ('defaultTimeout' in f) g.defaultTimeout = f.defaultTimeout.trim().toLowerCase() || '10m';
      }
      writeJson(CONFIG_FILE, config);
      await startBot(config);
      return done(back, 'Saved. Bot restarted.');
    }
    if (req.url === '/send') {
      try {
        const { channel, content, messageId, ...embed } = f;
        if (!channel?.trim()) throw new Error('pick a channel');
        if (!mayUse(channel.trim())) throw new Error('that channel is not in a community you can edit');
        if (messageId) {
          await editMessage(channel.trim(), messageId, content.trim(), embed);
          return done('/messages', 'Message edited.', { channel: channel.trim(), id: messageId });
        }
        const m = await sendMessage(channel.trim(), content.trim(), embed);
        return done('/messages', 'Message sent.', { channel: channel.trim(), id: m.id });
      } catch (err) {
        return send(page('/messages', `Send failed: ${err.message}`, f)); // keep the form filled so nothing is lost
      }
    }
    if (req.url === '/ticket-panel') {
      if (!R().gid) return send(page('/tickets', `Not sent. ${NO_COMMUNITY}`, f));
      const channel = f.channel?.trim();
      if (!/^\d{15,}$/.test(channel ?? '') || !mayUse(channel)) return send(page('/tickets', 'Not sent. Pick a channel.', f));
      try {
        const m = await sendTicketPanel(channel, f.title?.trim(), f.description?.trim());
        const g = (config.guilds[R().gid] ??= {});
        g.ticketPanels = [...(g.ticketPanels ?? []), m.id]; // shortcut: never pruned; a deleted panel's ID just stays harmlessly
        writeJson(CONFIG_FILE, config);
        return done('/tickets', 'Ticket panel sent.');
      } catch (err) {
        return send(page('/tickets', `Send failed: ${err.message}`, f));
      }
    }
    if (req.url === '/reaction-panel') {
      if (!R().gid) return send(page('/reactionroles', `Not sent. ${NO_COMMUNITY}`, f));
      const channel = f.channel?.trim();
      if (!/^\d{15,}$/.test(channel ?? '') || !mayUse(channel)) return send(page('/reactionroles', 'Not sent. Pick a channel.', f));
      try {
        const { id, roles: map } = await sendReactionRolePanel(channel, f.title?.trim(), f.description?.trim(), f.lines);
        const gid = listGuildItems().channels.find((c) => c.id === channel)?.guildId ?? R().gid; // the owner may pick any community's channel
        const g = (config.guilds[gid] ??= {});
        g.reactionRoles = { ...g.reactionRoles, [id]: map }; // shortcut: never pruned; a deleted panel's entry just stays harmlessly
        writeJson(CONFIG_FILE, config);
        return done('/reactionroles', 'Reaction role panel sent.');
      } catch (err) {
        return send(page('/reactionroles', `Send failed: ${err.message}`, f));
      }
    }
    if (req.url === '/load') {
      const { channel, message } = parseMessageRef(f.ref, f.channel);
      if (!channel || !message) return send(page('/messages', 'Give a message link, or a message ID plus its channel.'));
      if (!mayUse(channel)) return send(page('/messages', 'Load failed: that channel is not in a community you can edit.'));
      try {
        return send(page('/messages', '', await loadMessage(channel, message)));
      } catch (err) {
        return send(page('/messages', `Load failed: ${err.message}`));
      }
    }
    if (req.url === '/restart') { if (!R().owner) { res.writeHead(403); return res.end('Only the bot owner can restart it'); } await startBot(config); return done('/', 'Bot restarted.'); }
    if (req.url === '/custom-save') {
      const name = f.name?.trim().toLowerCase() ?? '', response = f.response?.trim() ?? '';
      const bad = badName(name, 'command');
      if (bad) return send(page('/custom', bad, f));
      if (!response || response.length > 2000) return send(page('/custom', 'Response must be 1-2000 characters.', f));
      const custom = readJson(CUSTOM_FILE);
      (custom[R().gid] ??= {})[name] = response;
      writeJson(CUSTOM_FILE, custom);
      return done('/custom', `Saved ${prefix()}${name}.`);
    }
    if (req.url === '/automod-save') {
      const rules = loadRules(R().gid);
      const existing = rules.findIndex((r) => r.id === f.id);
      const { rule, error } = parseRule(f, existing >= 0 ? f.id : randomBytes(6).toString('hex'));
      if (error) return send(page('/automod', `Not saved. ${error}`, { ...f, id: existing >= 0 ? f.id : '' }));
      if (existing >= 0) rules[existing] = rule; else rules.push(rule);
      saveRules(R().gid, rules); // read per message by the bot: no restart needed
      return done('/automod', `Saved rule "${rule.name}".`);
    }
    if (req.url === '/automod-json') {
      const { rules, error } = parseRulesJson(f.json ?? '');
      if (error) return send(page('/automod', `Not saved. ${error}`, { json: f.json ?? '' })); // keep what was typed
      saveRules(R().gid, rules);
      return done('/automod', `Saved ${rules.length} rule(s) from JSON.`);
    }
    if (req.url === '/automod-check-all') {
      const error = startNameCheck(R().gid, config.guilds[R().gid] ?? {});
      return error ? send(page('/automod', error)) : done('/automod', 'Started checking every member. The progress below updates by itself; staff alerts go to each rule\'s alert channel.');
    }
    if (req.url === '/automod-delete') {
      saveRules(R().gid, loadRules(R().gid).filter((r) => r.id !== f.id));
      return done('/automod', 'Rule deleted.');
    }
    if (req.url === '/scripts-save') {
      const name = f.name?.trim().toLowerCase() ?? '', code = f.code ?? '';
      const bad = badName(name, 'script') ?? (!code.trim() || code.length > 20000 ? 'The code must be 1-20000 characters.' : await checkLua(code));
      if (bad) return send(page('/scripts', `Not saved. ${bad}`, { ...f, name }));
      const scripts = readJson(SCRIPT_FILE);
      (scripts[R().gid] ??= {})[name] = code;
      writeJson(SCRIPT_FILE, scripts);
      return done('/scripts', `Saved ${prefix()}${name}.`);
    }
    if (req.url === '/scripts-delete') {
      const scripts = readJson(SCRIPT_FILE);
      delete scripts[R().gid]?.[f.name];
      writeJson(SCRIPT_FILE, scripts);
      return done('/scripts', `Deleted ${prefix()}${f.name}.`);
    }
    if (req.url === '/custom-delete') {
      const custom = readJson(CUSTOM_FILE);
      delete custom[R().gid]?.[f.name];
      writeJson(CUSTOM_FILE, custom);
      return done('/custom', `Deleted ${prefix()}${f.name}.`);
    }
    res.writeHead(404); res.end();
  } catch (err) {
    console.error(err);
    res.writeHead(500); res.end('Error: ' + err.message);
  }
}

startBot(config);
