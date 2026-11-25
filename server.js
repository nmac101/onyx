import { createServer } from 'node:http';
import { gzipSync } from 'node:zlib';
import { loadRules, parseRule, parseRulesJson, saveRules } from './automod.js';
import { readFileSync, writeFileSync } from 'node:fs';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { daily, summary } from './insights.js';
import { loadNotifications, saveNotifications } from './notify.js';
import { limit } from './ratelimit.js';
import { checkLua, customScripts, SCRIPT_FILE, SCRIPT_TIMEOUT_MS } from './scripts.js';
import { badPunishScript, PUNISH_DEFAULT } from './reposcan.js';
import { ticketSetting } from './tickets.js';
import { BUILTIN, COMMANDS, LUA_OTHER, LONG_NAMES, listGuildItems, listGuilds, aliasesFromRows, parseDuration, parseActionAliases, parseAutoActions, editMessage, loadMessage, parseMessageRef, sendMessage, sendTicketPanel, startBot, status, WARN_FILE, NOTE_FILE, ACTION_FILE, CUSTOM_FILE, customCommands, fetchMissingNames, memberName, nameChecks, startNameCheck } from './bot.js';

const CONFIG_FILE = new URL('./config.json', import.meta.url);
const HOST = process.env.HOST ?? '0.0.0.0';
const PORT = Number(process.env.PORT ?? 16687);

const readJson = (f) => { try { return JSON.parse(readFileSync(f, 'utf8')); } catch { return {}; } };
const writeJson = (f, d) => writeFileSync(f, JSON.stringify(d, null, 2), { mode: 0o600 });

// token and password are global; everything else is per community, in guilds: { guildId: { prefix, jtc, ... } }.
const config = { token: '', guilds: {}, ...readJson(CONFIG_FILE) };
if (!config.password) {
  config.password = randomBytes(12).toString('base64url');
  writeJson(CONFIG_FILE, config);
  console.log(`Web UI login -> user: admin  password: ${config.password}  (stored in config.json)`);
}

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

function authorized(req) {
  const [, b64] = (req.headers.authorization ?? '').split(' ');
  const pass = Buffer.from(b64 ?? '', 'base64').toString().split(':').slice(1).join(':');
  const a = Buffer.from(pass), b = Buffer.from(config.password);
  return a.length === b.length && timingSafeEqual(a, b);
}

const PAGES = {
  '/': 'Dashboard', '/commands': 'Documentation', '/automod': 'AutoMod', '/messages': 'Messages', '/history': 'Moderation history', '/notifications': 'Notifications',
  '/settings': 'General', '/moderation': 'Moderation', '/aliases': 'Aliases', '/custom': 'Custom commands', '/scripts': 'Custom Lua', '/voice': 'Join to Create', '/tickets': 'Tickets',
};
// The community the per-community pages show and save, picked in the nav.
// shortcut: module state set at the start of each request; fine for the single admin login, pass it along if that changes.
let gid = '';
/** Communities to pick from: the ones the bot is in, plus any with saved settings (the bot may be offline). */
function communities() {
  const live = listGuilds().map((g) => ({ id: g.id, name: g.name }));
  return [...live, ...Object.keys(config.guilds).filter((id) => !live.some((g) => g.id === id)).map((id) => ({ id, name: id }))];
}
const gc = () => config.guilds[gid] ?? {}; // read only: saving creates the entry
const prefix = () => gc().prefix || '%';
const NO_COMMUNITY = 'No community picked. Start the bot so it can list the communities it is in, then pick one at the top left.';
const COMMUNITY_PAGES = ['/', '/notifications', '/history', '/automod', '/settings', '/moderation', '/aliases', '/custom', '/scripts', '/voice', '/tickets'];
const pre = () => esc(prefix());
/** A user for tables: cached username (if any) and ID. */
const who = (id) => { const n = memberName(gid, id); return `${n ? `${esc(n)} ` : ''}<code>${esc(id)}</code>`; };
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
  const kw = r.type !== 'mention_spam', type = ['mention_spam', 'member_name'].includes(r.type) ? r.type : 'keyword';
  const TYPES = { keyword: 'Keyword', mention_spam: 'Mention spam', member_name: 'Member name' };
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
A match gives the member a random nickname (like <code>CleverOtter</code>) and DMs them to change their name, instead of kicking or banning; the kick or ban only happens if the rename fails.</p>
<p>${box('enabled', 'Enabled')}</p>
<fieldset class="only-kw"><legend>What to look for</legend>
<label>Words or phrases to look for</label><textarea name="keywords" rows="3">${v('keywords')}</textarea>
${hint(`One per line, or separated by commas. Capital letters make no difference. A plain entry only matches a whole word: <code>cat</code> matches "a cat" but not "catalog".
Put <code>*</code> where extra letters are allowed: <code>cat*</code> also matches "catalog", <code>*cat</code> also matches "bobcat", and <code>*cat*</code> matches anywhere, even inside "education".
A "word" is everything between two spaces, so punctuation is part of it: <code>cat</code> does not match "cat!", but <code>cat*</code> does. Up to 1000 entries of up to 60 characters each.`)}
<label>Patterns (regular expressions; advanced, optional)</label><textarea name="regex" rows="2">${v('regex')}</textarea>
${hint('One per line, for things a word list cannot describe, such as links. Capital letters make no difference. Up to 10 patterns of up to 260 characters each.')}
<label>Exceptions (optional)</label><textarea name="allow" rows="2">${v('allow')}</textarea>
${hint('Words that are fine even though they contain something from the list above. Example: you look for <code>*cat*</code> but list <code>education</code> here. Written the same way as the words above; up to 100.')}</fieldset>
<fieldset class="only-ms"><legend>Mention limit</legend>
<label>Most users and roles one message may mention (1 to 50)</label><input name="mentionLimit" type="number" min="1" max="50" value="${v('mentionLimit')}">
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
<br>• Write the steps here, as a script, the same way as an alias's script. Example: <code>warn Breaking the rules; timeout 1h; ban; expires 30d</code> gives a warning the 1st time, a 1 hour timeout the 2nd time and a ban from the 3rd time on, and stops counting an offence after 30 days. Steps written here keep their own count for this rule only.
<br>The full format is explained under <a href="/commands#scripting">Scripting</a> in the Documentation.`)}</fieldset>
<fieldset><legend>Who and where this rule ignores</legend><div class="row">
<div><label>Members with any of these roles (up to 20)</label>${picker('exemptRoles', roles(), ids('exemptRoles'), true)}</div>
<div class="only-msg"><label>Messages in these channels (up to 50)</label>${picker('exemptChannels', channels(MESSAGES), ids('exemptChannels'), true)}</div></div></fieldset>
<p><button>${id ? 'Save rule' : 'Create rule'}</button>
${id ? `<button class="danger" formaction="/automod-delete" formnovalidate onclick="return confirm('Delete this rule?')">Delete rule</button>` : ''}</p></form></details>`;
}

// Channel kinds for pickers (Fluxer channel types).
const TEXT = [0, 5], VOICE = [2], CATEGORY = [4], MESSAGES = [0, 2, 5];
// Only the current community's, unless `any` (the Messages page can post anywhere).
const channels = (types, any) => listGuildItems().channels.filter((c) => types.includes(c.type) && (any || c.guildId === gid))
  .map((c) => ({ ...c, name: c.type === 4 ? c.name : `${c.type === 2 ? '🔊' : '#'}${c.name}` }));
const roles = () => listGuildItems().roles.filter((r) => r.guildId === gid);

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
  const guilds = listGuilds().filter((g) => g.id === gid);
  if (!guilds.length) return `<p>${gid ? 'The bot is not in the picked community.' : NO_COMMUNITY}</p>`;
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

/** The Aliases editor: one row per alias (name + script), stored as "name = script" lines in config.actionAliases. */
function aliasRows(text) {
  const row = (name = '', script = '') => `<div class="row alias-row" style="align-items:center;margin:.3em 0">
<input name="aliasName" value="${esc(name)}" placeholder="s" maxlength="32" autocomplete="off" style="flex:0 0 8em">
<input name="aliasScript" value="${esc(script)}" placeholder="timeout 10m Spamming; timeout 1d; ban" autocomplete="off">
<button type="button" class="sec" style="flex:0" title="Remove this alias" aria-label="Remove this alias" onclick="this.parentElement.remove()">✕</button></div>`;
  const rows = String(text ?? '').split('\n').map((l) => l.trim()).filter(Boolean).map((l) => {
    const i = l.indexOf('=');
    return i < 0 ? row('', l) : row(l.slice(0, i).trim(), l.slice(i + 1).trim());
  });
  return `<div class="row" style="font-weight:bold;margin-top:.5em"><span style="flex:0 0 8em">Alias</span><span>Script</span><span style="flex:0;padding:0 1.2em"></span></div>
<input type="hidden" name="aliasRows" value="1"><div id="aliasList">${rows.join('') || row()}</div><template id="aliasNew">${row()}</template>
<p><button type="button" class="sec" onclick="aliasList.append(aliasNew.content.cloneNode(true))">+ Add alias</button></p>`;
}

/** The Documentation's Scripting diagram: one example, each part in its own colour with what may go there. */
const SCRIPT_SVG = '<svg viewBox="0 0 800 285" role="img" style="width:100%;max-width:800px;display:block;margin:.5em 0" font-size="12" fill="none" stroke-width="2" aria-label="Example script: timeout 10m Spamming; timeout 1d; …; ban; expires 30d. First the action: warn, timeout, kick or ban. After timeout, a length: a number and a unit, s, m, h, d or w. Then the reason the user is told, which cannot contain a semicolon. Optional later steps, separated by semicolons, each an action only: timeout 1d is the 2nd step, for the 2nd time; more steps (3rd, 4th and so on) can be added after it the same way; ban is the last step here, and the last step repeats from then on. Optional and last: expires and a length, after which an offence stops counting."><g font-family="monospace" font-size="22"><text x="30" y="135" textLength="98" fill="#ff8a65">timeout</text><text x="142" y="135" textLength="42" fill="#4fc3f7">10m</text><text x="198" y="135" textLength="112" fill="#aed581">Spamming</text><text x="310" y="135" textLength="14" fill="#888">;</text><text x="338" y="135" textLength="140" fill="#ce93d8">timeout 1d</text><text x="478" y="135" textLength="14" fill="#888">;</text><text x="548" y="135" textLength="42" fill="#ce93d8">ban</text><text x="520" y="135" textLength="14" fill="#888">;</text><text x="506" y="135" textLength="14" fill="#ce93d8">…</text><text x="590" y="135" textLength="14" fill="#888">;</text><text x="618" y="135" textLength="154" fill="#ffd54f">expires 30d</text></g><path d="M30 110H128M79 110V92" stroke="#ff8a65"/><text x="79" y="52" text-anchor="middle" fill="#ff8a65" font-weight="bold">Action</text><text x="79" y="68" text-anchor="middle" fill="#ddd">warn, timeout,</text><text x="79" y="84" text-anchor="middle" fill="#ddd">kick or ban</text><path d="M142 148H184M163 148V166" stroke="#4fc3f7"/><text x="163" y="182" text-anchor="middle" fill="#4fc3f7" font-weight="bold">Length (only after timeout)</text><text x="163" y="198" text-anchor="middle" fill="#ddd">a number and a unit: s m h d w</text><text x="163" y="214" text-anchor="middle" fill="#ddd">such as 30s, 10m, 1h30m, 2w</text><path d="M198 110H310M254 110V92" stroke="#aed581"/><text x="254" y="52" text-anchor="middle" fill="#aed581" font-weight="bold">Reason</text><text x="254" y="68" text-anchor="middle" fill="#ddd">what the user is told</text><text x="254" y="84" text-anchor="middle" fill="#ddd">any text without ;</text><path d="M338 148H478M408 148V166" stroke="#ce93d8"/><text x="408" y="182" text-anchor="middle" fill="#ce93d8" font-weight="bold">2nd step (optional)</text><text x="408" y="198" text-anchor="middle" fill="#ddd">the 2nd time:</text><text x="408" y="214" text-anchor="middle" fill="#ddd">an action only</text><path d="M548 148H590M569 148V166" stroke="#ce93d8"/><text x="569" y="182" text-anchor="middle" fill="#ce93d8" font-weight="bold">Last step</text><text x="569" y="198" text-anchor="middle" fill="#ddd">repeats from</text><text x="569" y="214" text-anchor="middle" fill="#ddd">then on</text><path d="M618 110H772M695 110V92" stroke="#ffd54f"/><text x="695" y="52" text-anchor="middle" fill="#ffd54f" font-weight="bold">expires (optional, always last)</text><text x="695" y="68" text-anchor="middle" fill="#ddd">a length: an offence this old</text><text x="695" y="84" text-anchor="middle" fill="#ddd">stops counting</text><rect x="501" y="114" width="24" height="29" rx="4" stroke="#ce93d8" stroke-dasharray="4 3"/><path d="M513 148V222" stroke="#ce93d8" stroke-dasharray="4 3"/><text x="513" y="238" text-anchor="middle" fill="#ce93d8" font-weight="bold">+ more steps</text><text x="513" y="254" text-anchor="middle" fill="#ddd">3rd, 4th, …</text></svg>';
const SETTINGS_PAGES = ['/settings', '/moderation', '/aliases', '/custom', '/scripts', '/voice', '/tickets'];
/** Why `name` can't be a custom command or script (`kind`), or null. Built-ins win over both, and a name is one or the other. */
function badName(name, kind) {
  // `in {}`: names like __proto__ and constructor can't be stored as plain object keys reliably
  if (!/^[a-z0-9_-]{1,32}$/.test(name) || name in {}) return 'Name must be 1-32 letters, digits, - or _ (and not a reserved word).';
  if (Object.hasOwn(COMMANDS, name) || Object.hasOwn(LONG_NAMES, name) || BUILTIN.includes(name)) return `${prefix()}${name} is a built-in command.`;
  if (kind === 'script' && Object.hasOwn(customCommands(gid), name)) return `${prefix()}${name} is already a custom command.`;
  if (kind === 'command' && Object.hasOwn(customScripts(gid), name)) return `${prefix()}${name} is already a custom script.`;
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
<form method="post" action="/restart" onsubmit="return confirm('Restart the bot? It is offline for a few seconds.')"><button class="sec">Restart bot</button></form></div>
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
<li><b>Choosing the user.</b> <code>&lt;user&gt;</code> is an @mention, a user ID, or a <b>name</b>: a username (<code>${p}l Onyx#4917</code>, or just <code>${p}l onyx</code>), display name or nickname, in any case; put quotes around one with spaces (<code>${p}l "Some Name"</code>). If several members have that name, the bot lists them, numbered (display name, profile picture and username, without mentioning anyone), and you react with the number of the one you mean or reply to the list with it, within a minute; the list (and your reply) is deleted afterwards. Names only work for members in the server, so not for <code>${p}ub</code>, and <code>${p}r</code> takes role names. You can also leave it out and use the command as a <b>reply</b> to one of the user's messages: replying with <code>${p}t 1d spam</code> times out whoever wrote that message. <b>Forwarding</b> works too: forward the user's message to any channel the bot can see (a staff channel, say) with the command as the forward's comment, such as <code>${p}l</code>, or type the command there within 2 minutes; replying to a forwarded message also picks its original author. As with a reply, <code>${p}w</code>, <code>${p}t</code>, <code>${p}k</code> and <code>${p}b</code> then delete the original message. Several users can be given at once, one after another: <code>${p}k @a @b spam</code> or <code>${p}a @a @b s</code> does it to each of them.</li>
<li><b>Several commands in one message.</b> Put <code>;</code> or <code>&amp;</code> between them to run them all, <code>&amp;&amp;</code> to run the next one only if the one before worked, or <code>||</code> to run it only if the one before failed: <code>${p}w @a spam &amp;&amp; ${p}t @a 1h spam</code>, <code>${p}k @a || ${p}b @a</code>. A separator only counts right before <code>${p}</code>, so a reason like "Tom &amp; Jerry" is left alone. Up to 10 commands per message.</li>
<li><b>Silent commands.</b> Add <code>-s</code> (or <code>--silent</code>) anywhere after the command and the bot posts nothing at all: no result, no error, no DM to the user. The action still happens and is logged, and the command message is still deleted. <code>${p}b @a spam -s</code>. In a chain, it applies to the command it's in.</li>
<li><b>Editing a command.</b> If the command message is still there (it failed, or the bot can't delete messages), editing it redoes it: the bot undoes what the old version did, runs the new one and edits its reply to match. Removing the command undoes it. Commands that can't be undone (kick, purge, <code>${p}u</code>, <code>${p}dw</code>, <code>${p}dn</code>) are left as they were. AutoMod also checks edited messages.</li>
<li><b>The reason</b> is optional. It is sent to the user by DM and saved in the server's audit log. Without one it reads "No reason provided".</li>
<li><b>Who can use a command.</b> You need the permission shown in the middle column. A command from someone without it is deleted and gets no reply (the bot needs the Manage Messages permission to delete it).</li>
<li><b>Who you can act on.</b> Only users whose highest role is below yours. Nobody can act on the server owner, on themselves or on the bot.</li>
<li><b>Members with no role at all</b> are ignored, except <code>${p}close</code> in their own ticket. Members with any role can use <code>${p}help</code> (lists the commands), the <a href="/custom">custom commands</a> and the <a href="/scripts">custom Lua</a> commands. Anyone, even with no role, can open a ticket (a private channel with staff) by clicking 🎫 on a ticket panel; <code>${p}open</code> needs Manage Channels. <code>${p}close</code> inside a ticket closes it, and staff can <code>${p}pin [new name]</code> it to move it to the pinned tickets category (see Settings › <a href="/tickets">Tickets</a>).</li>
<li><b>Other names.</b> Each command can also be typed with a longer name: ${Object.entries(LONG_NAMES).map(([l, s]) => `<code>${p}${l}</code> = <code>${p}${s}</code>`).join(', ')}.</li>
<li><b>The prefix</b> is the <code>${p}</code> every command starts with. It can be changed under Settings › <a href="/settings">General</a>.</li></ul>
<h2 id="scripting">Scripting</h2>
<p>A script describes a punishment: what to do, why, and how it gets tougher each time the same person offends again. Scripts are used by
<a href="#aliases">aliases</a> (Settings › <a href="/aliases">Aliases</a>), by the "Alias or escalating action" field of <a href="/automod">AutoMod</a> rules, and by the malicious GitHub repo punishments (Settings › <a href="/moderation">Moderation</a>). This is everything a script can contain:</p>
${SCRIPT_SVG}
<p>Only the action is required. The simplest useful script is an action and a reason, such as <code>timeout 10m Spamming</code>.</p>
<details class="card guide"><summary>Tougher each time (optional)</summary>
<p>After the reason, add what should happen the 2nd time, the 3rd time and so on, separated by <code>;</code>. Each extra step is only an action; the reason stays the same.</p>
<p>Example script: <code>timeout 10m Spamming; timeout 1d; ban</code></p><ul>
<li>The 1st time for a user: a 10 minute timeout. The 2nd time: a 1 day timeout. The 3rd time and every time after: a ban. The last step keeps repeating.</li>
<li>The count is kept separately for each user and each script: per alias, or per AutoMod rule for steps written in the rule itself. An AutoMod rule that names an alias shares that alias's count.</li>
<li>Undoing the action with <code>${pre()}u</code> takes it off the count again (a kick can't be undone, so it stays counted).</li>
<li>Because <code>;</code> separates the steps, a reason can't contain one.</li></ul>
</details><details class="card guide"><summary>Forgetting old offences (optional)</summary>
<p>As the last part of the script, add <code>expires</code> and a length. An offence then stops counting once it is that old. Without <code>expires</code>, offences count forever.</p>
<p>Example script: <code>warn Spamming; kick; ban; expires 30m</code></p><ul>
<li>One offence: a warning. A second one within 30 minutes: a kick. If the second one comes later than that, the first is already forgotten, so it is a warning again.</li>
<li>Once a user has been kicked or banned this way, the offences counted up to then are never forgotten. In the example, a kicked user who comes back and offends again is banned, however much later that is.</li></ul></details>
<h2 id="aliases">Aliases</h2><p>An alias is a short name for a <a href="#scripting">script</a>, set up under Settings › <a href="/aliases">Aliases</a>. Moderators type the short name instead of the whole thing, so the same offence always gets the same punishment.
An alias name is short and has no spaces. The examples below use alias <code>s</code> with the script <code>timeout 10m Spamming</code>.</p><ul>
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
    const rules = loadRules(gid);
    // A rejected save comes back in `f`: show what was typed, not the stored rule.
    const forms = rules.map((r) => ruleForm(f.id === r.id ? f : r, r.id, f.id === r.id)).join('');
    return `<p>AutoMod checks every message as it is sent, and (with Member name rules) members' names. Each rule below says what to look for and what to do when a message matches.</p><ul>
<li>A rule only works while <b>Enabled</b> is ticked.</li>
<li>The server owner and members with the Manage Server or Administrator permission are never checked.</li>
<li>A message that AutoMod deletes is not run as a command either.</li>
<li>Messages sent while the bot was offline (a restart, or a lost connection) are checked as soon as it is back. Commands typed in that time are not run.</li></ul>
<h2>Check everyone now</h2><div class="card" id="namecheck"${nameChecks[gid]?.state === 'running' ? ' data-running' : ''}>${(() => {
  const c = nameChecks[gid], n = (x) => Number(x ?? 0).toLocaleString('en');
  const names = rules.filter((r) => r.enabled && r.type === 'member_name').length;
  const state = !c ? '' : `<p>${c.state === 'running' ? `⏳ Checking: ${n(c.done)} of about ${n(c.total)} members so far` : c.state === 'done' ? `✅ Last check: ${n(c.done)} members` : `❌ The last check stopped after ${n(c.done)} members: ${esc(c.error)}`}, ${n(c.matched)} matched a rule (started <time datetime="${esc(c.at)}">${esc(c.at)}</time>).
${c.state === 'running' ? 'This updates by itself.' : ''}</p>
${c.state === 'running' && Date.now() - c.last > 30e3 ? `<p>⏸️ No progress for ${Math.round((Date.now() - c.last) / 60e3) || 'under 1'} min: Fluxer is probably rate-limiting the bot (it then waits up to about 10 minutes). It carries on by itself; commands and AutoMod are slow until then.</p>` : ''}`;
  return `<p>Member name rules normally check a member only when they join or change a name. This checks every member's names now, against the ${names} enabled Member name rule(s), and does what those rules say to everyone who matches: they can be kicked or banned. Fluxer allows 20 kicks per 10 seconds, so many matches take a little while.</p>
${state}<form method="post" action="/automod-check-all" onsubmit="return confirm('Check every member now? Everyone whose name matches an enabled Member name rule gets that rule\'s actions, such as a kick or ban.')">
<button class="danger" ${!names || c?.state === 'running' ? 'disabled' : ''}>Check everyone now</button></form>${names ? '' : hint('Turn on or add a Member name rule first.')}`;
})()}</div>
${nameChecks[gid]?.state === 'running' ? `<script>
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
<p>Fields of a rule: <code>name</code> (text), <code>enabled</code> (true or false), <code>type</code> (<code>"keyword"</code>, <code>"mention_spam"</code> or <code>"member_name"</code>),
<code>keywords</code>, <code>regex</code>, <code>allow</code> (lists of text), <code>mentionLimit</code> (number), <code>block</code> (true or false), <code>blockMessage</code> (text),
<code>alertChannel</code> (a channel ID), <code>timeout</code> (a length such as <code>"10m"</code>), <code>warn</code>, <code>kick</code>, <code>ban</code> (true or false),
<code>alias</code> (text), <code>exemptRoles</code>, <code>exemptChannels</code> (lists of IDs).</p>
<p><code>id</code> is what makes a rule the same rule after saving: keep it when editing a rule, and leave it out to add a new one. Counts of past offences for steps written in a rule belong to its <code>id</code>.</p>
<form method="post" action="/automod-json"><textarea name="json" rows="20" spellcheck="false" style="font-family:monospace;font-size:13px">${esc(f.json ?? JSON.stringify(rules, null, 2))}</textarea>
<p><button>Save JSON</button></p></form></details>
${'id' in f || 'json' in f ? "<script>document.querySelector('details.card[open]').scrollIntoView()</script>" : ''}`;
  },
  '/custom': (f) => {
    const p = pre();
    const entries = Object.entries(customCommands(gid)).sort(([a], [b]) => a.localeCompare(b));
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
    const entries = Object.entries(customScripts(gid)).sort(([a], [b]) => a.localeCompare(b));
    const code = (text) => `<textarea name="code" rows="${Math.min(30, Math.max(6, String(text ?? '').split('\n').length + 1))}" maxlength="20000" required spellcheck="false" style="font-family:monospace;font-size:13px">${esc(text)}</textarea>`;
    const rows = entries.map(([name, text]) => `<details class="card guide"${f.name === name ? ' open' : ''}><summary><code>${p}${esc(name)}</code></summary>
<form method="post" action="/scripts-save"><input type="hidden" name="name" value="${esc(name)}">${code(f.name === name ? f.code : text)}<p><button>Save</button></p></form>
${dangerForm('/scripts-delete', 'name', name, 'Delete', 'Delete this script?')}</details>`).join('');
    const fn = (lua, usage, desc) => `<tr><td><code>${esc(lua)}(${esc(usage.split(' ').slice(1).join(', '))})</code></td><td>${esc(desc)}</td></tr>`;
    const cmds = [...Object.entries(COMMANDS).map(([, c]) => fn(c.lua, c.usage, c.desc.split(':')[0])),
      fn(LUA_OTHER.help, 'help', 'Help'), fn(LUA_OTHER.open, 'open [subject]', 'Open a ticket'), fn(LUA_OTHER.close, 'close', 'Close this ticket'), fn(LUA_OTHER.pin, 'pin [name]', 'Pin and rename this ticket')].join('');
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
    const list = loadNotifications(gid);
    const TYPES = { ban_evasion: '🚫 Possible ban evasion', impersonation: '🎭 Possible impersonation', returning: '↩️ Returning member', raid: '🌊 Possible raid', reaction_spam: '😵 Reaction spam' };
    const rows = [...list].reverse().map((n) => `<tr${n.read ? '' : ' style="background:#2a2438"'}><td><time datetime="${esc(n.at)}">${esc(String(n.at).slice(0, 16).replace('T', ' '))} UTC</time>${n.read ? '' : ' <b>new</b>'}</td>
<td>${TYPES[n.type] ?? esc(n.type)}</td><td>${who(n.user)}</td><td>${esc(n.text)}${n.other ? `<br><small>Looks like: ${who(n.other)}</small>` : ''}</td></tr>`).join('');
    return `<p>Things worth a look, checked when someone joins, changes a name or reacts. They are only hints: nothing is done to anyone automatically.</p><ul>
<li><b>Possible ban evasion:</b> a name that looks like the name of someone banned here (bans from now on; older bans have no names saved).</li>
<li><b>Possible impersonation:</b> a name that looks like a staff member's (Moderate Members or Administrator) or a bot's. Look-alikes count: <code>M0d</code> = <code>mod</code>, <code>rn</code> = <code>m</code>, accents and symbols are ignored, and one letter may differ in names of 5+ letters.</li>
<li><b>Returning member:</b> someone with warnings, timeouts, kicks or bans in the <a href="/history">history</a> joined again.</li>
<li><b>Possible raid:</b> 10 or more members joined within a minute.</li>
<li><b>Reaction spam:</b> someone without a staff permission reacted to 10 or more different messages within a minute, in channels normal members can write in (the role under Settings › Moderation counts as normal).</li></ul>
${rows ? `<table><tr><th>When</th><th>What</th><th>User</th><th>Details</th></tr>${rows}</table>` : hint('Nothing yet.')}`;
  },
  '/history': () => {
    // Everything for this community, newest first: warnings, notes, and timeouts / kicks / bans / unbans.
    const DID = { t: (a) => `🔇 Timeout (${esc(a.dur)})`, k: () => '👢 Kick', b: () => '🔨 Ban', ub: () => '✅ Unban', ut: () => '🔊 Timeout removed' };
    const rows = [];
    const add = (file, kind, fmt) => {
      for (const [key, list] of Object.entries(readJson(file))) {
        const [g, user] = key.split(':');
        if (g === gid) list.forEach((e, i) => rows.push({ kind, key, user, by: e.by, at: String(e.at ?? ''), ...fmt(e, i) }));
      }
    };
    add(WARN_FILE, 'w', (w, i) => ({ what: `⚠️ Warning #${i + 1}`, text: w.reason }));
    add(ACTION_FILE, 'a', (a) => ({ what: DID[a.action]?.(a) ?? esc(a.action), text: a.reason }));
    add(NOTE_FILE, 'n', (n, i) => ({ what: `📝 Note #${i + 1}`, text: n.text }));
    rows.sort((x, y) => y.at.localeCompare(x.at));
    const tr = (r) => `<tr data-s="${esc(`${r.user} ${memberName(gid, r.user) ?? ''} ${r.by} ${memberName(gid, r.by) ?? ''}`.toLowerCase())}">
<td><time datetime="${esc(r.at)}">${esc(r.at.slice(0, 16).replace('T', ' '))} UTC</time></td><td>${who(r.user)}</td><td>${r.what}</td><td>${esc(r.text)}</td><td>${who(r.by)}</td></tr>`;
    const count = (k) => rows.filter((r) => r.kind === k).length;
    return `<p>Every moderation action in this community, newest first: ${count('w')} warning(s), ${count('a')} timeout(s), kick(s), ban(s) and unban(s), and ${count('n')} private note(s).
They come from commands, aliases, AutoMod, the automatic actions after warnings, and timeouts, kicks, bans and unbans done in Fluxer itself (while the bot is online). Timeouts, kicks, bans and unbans are only listed from when the bot started recording them.</p>
${hint(`Warning and note numbers are the ones <code>${pre()}l</code> shows and <code>${pre()}dw</code> / <code>${pre()}dn</code> use. Notes are private: users are never told about them.`)}
<input type="search" placeholder="Filter by user or moderator (name or ID)…" autocomplete="off"
oninput="for(const r of document.querySelectorAll('tr[data-s]'))r.hidden=!r.dataset.s.includes(this.value.toLowerCase())">
${rows.length ? `<table><tr><th>When</th><th>User</th><th>Action</th><th>Reason / note</th><th>By</th></tr>${rows.map(tr).join('')}</table>` : hint('Nothing yet.')}`;
  },
  // Settings pages: each form saves only its own fields. `f` holds rejected input so nothing typed is lost.
  '/settings': () => settingsForm('/settings', `<label>Bot token: the secret key the bot logs in with ${config.token ? '(already set; leave empty to keep it)' : '(not set yet)'}</label>
<input name="token" type="password" autocomplete="off" placeholder="${config.token ? '••••••••' : 'Paste bot token'}">
<label>Command prefix in this community: the character(s) every command starts with</label><input name="prefix" value="${pre()}" maxlength="5" required>
<label>New password for this website (leave empty to keep the current one)</label><input name="password" type="password" autocomplete="new-password">`),
  '/moderation': (f) => settingsForm('/moderation', `<label>Default timeout length</label>
<input name="defaultTimeout" value="${esc(f.defaultTimeout ?? (gc().defaultTimeout || '10m'))}" maxlength="20" required>
${hint(`Used when <code>${pre()}t</code> is typed without a length. ${LENGTHS}. For example <code>10m</code>, <code>1h</code> or <code>1h30m</code>.`)}
<label>Messages the bot posts after a kick or ban</label>
<textarea name="kickBanMessages" rows="4" placeholder="{user} was {action} by {mod}: {reason}">${esc(f.kickBanMessages ?? gc().kickBanMessages)}</textarea>
${hint(`One message per line; each time, one line is picked at random. Leave empty for the standard message. These are filled in for you:
<code>{user}</code> the person's name, <code>{reason}</code> the reason, <code>{mod}</code> the moderator's name, <code>{action}</code> the word "kicked" or "banned".`)}
<label>Automatic actions after warnings</label>
<textarea name="autoActions" rows="4" placeholder="3 timeout 10m">${esc(f.autoActions ?? gc().autoActions)}</textarea>
${hint(`One per line: a number of warnings, then what to do: <code>timeout</code> and a length, <code>kick</code>, or <code>ban</code>.
Example: <code>3 timeout 10m</code> gives a 10 minute timeout when a user gets their 3rd warning; <code>5 kick</code> kicks at the 5th.
Each line runs once, at the moment a user reaches exactly that number of warnings.`)}
<label>Normal member role (optional)</label>
${picker('purgeRole', roles(), f.purgeRole ?? gc().purgeRole, false, 'None (@everyone only)')}
${hint(`<code>${pre()}p … all</code> and <code>${pre()}c!</code> only touch the channels a normal member can see, so staff channels are left alone.
A normal member is someone with no role, plus this role if you pick one. Pick the role every regular member has, if your server gives everyone one.`)}
<fieldset><legend>Anti-nuke</legend>
<p class="hint">Always on. Anyone except the owner who, within 10 minutes, bans or kicks more than 5 members, deletes more than 2 channels or more than 1 role, or prunes members, loses every role with a moderation permission (only roles below Onyx's). Bans and kicks through Onyx's commands count for the moderator who typed them.</p>
<label>Alert channel for anti-nuke (optional)</label>
${picker('nukeAlert', channels(TEXT), f.nukeAlert ?? gc().nukeAlert, false, 'None (DM the owner)')}
${hint('Pick a channel the moderators being watched can\'t delete or hide from the rest of staff.')}</fieldset>
<fieldset><legend>AutoMod: this server's own Fluxer links</legend>
<input type="hidden" name="ownLinksForm" value="1"><label style="display:inline"><input type="checkbox" name="ownLinks" style="width:auto" ${(f.ownLinksForm ? f.ownLinks === 'on' : gc().ownLinks !== false) ? 'checked' : ''}> Always allow Fluxer links to this server</label>
${hint('AutoMod message rules ignore links to this server\'s channels and messages (<code>fluxer.app/channels/…</code> or <code>fluxer.com/channels/…</code>) and invites to this server (<code>fluxer.gg/…</code>, <code>fluxer.app/invite/…</code>, <code>fluxer.com/invite/…</code>), whatever the rule. Invites to other servers are still checked. On by default.')}</fieldset>
<fieldset><legend>Malicious GitHub repos</legend>
<input type="hidden" name="repoScanForm" value="1"><label style="display:inline"><input type="checkbox" name="repoScan" style="width:auto" ${(f.repoScanForm ? f.repoScan === 'on' : gc().repoScan) ? 'checked' : ''}> Check the executables and scripts in GitHub repo links on VirusTotal, and punish members who post malicious ones</label>
${hint(`For every <code>github.com/owner/repo</code> link a member posts, the repo's executables (<code>.exe .msi .scr</code>) and script files (<code>.bat .cmd .ps1 .vbs .hta .js .sh .py</code>…), in the repo and in its latest release's downloads, are checked on <a href="https://www.virustotal.com">VirusTotal</a>: looked up by fingerprint, and uploaded if VirusTotal has never seen them (uploaded files are shared with VirusTotal's security partners, so only public repos are checked). Up to 10 files per repo, executables first; zip files and files over 100 MB are not checked.
<br>• <b>Malicious</b> (5 or more antivirus engines flag a file): the message is deleted and the member gets the punishment below (by default a 24 hour timeout).
<br>• <b>Dangerous</b> (1 to 4 engines): the message is deleted, and the member gets the punishment below if one is set (none by default).
<br>Staff are alerted either way and can ban if it was really malware: a few engines often flag real tools such as cheats or mod loaders.
<br>Staff (Moderate Members, Manage Server or Administrator) are never checked. A repo is checked once a day at most. VirusTotal's free API allows 4 requests a minute, so a check can take a few minutes, and the message is up until then. It also allows 500 requests a day and 15,500 a month; the bot keeps count, and when they run out it stops checking until the next day (UTC). A clean result doesn't prove a repo is safe.`)}
<label>Punishment for a malicious repo (optional)</label>
<input name="repoScanMalicious" value="${esc(f.repoScanMalicious ?? gc().repoScanMalicious ?? PUNISH_DEFAULT.malicious)}" placeholder="No punishment (only the message is deleted)" autocomplete="off">
<label>Punishment for a dangerous repo (optional)</label>
<input name="repoScanDangerous" value="${esc(f.repoScanDangerous ?? gc().repoScanDangerous ?? PUNISH_DEFAULT.dangerous)}" placeholder="No punishment (only the message is deleted)" autocomplete="off">
${hint('A <a href="/commands#scripting">script</a>, such as <code>timeout 24h Malicious GitHub repo</code> or <code>warn Dangerous GitHub repo; timeout 1d; ban; expires 30d</code>. It gets tougher each time the same member posts another one (counted separately for malicious and dangerous). The repo and the flagged file are added to the reason. Leave it empty for no punishment.')}
<label>Alert channel for repo scans (optional)</label>
${picker('repoScanAlert', channels(TEXT), f.repoScanAlert ?? gc().repoScanAlert, false, 'No alert')}
<label>Role to mention when a repo is malicious (optional)</label>
${picker('repoScanPing', roles(), f.repoScanPing ?? gc().repoScanPing, false, 'No one')}
${hint('Mentioned at the start of the alert for a malicious repo (not a dangerous one), so its members get notified. Only this role is pinged by the alert. Needs an alert channel above. The bot can only mention a role that is mentionable, unless it has the Mention @everyone, @here and All Roles permission.')}
<label>VirusTotal API key (required for the scan) ${gc().virustotalKey ? '(set; leave empty to keep it, or type <code>clear</code> to remove it)' : ''}</label>
<input name="virustotalKey" type="password" autocomplete="off" placeholder="${gc().virustotalKey ? '••••••••' : 'from virustotal.com › your profile › API key'}">
${hint('A free account\'s key works. Without a key, nothing is scanned.')}
<label>GitHub token (optional) ${gc().githubToken ? '(set; leave empty to keep it, or type <code>clear</code> to remove it)' : ''}</label>
<input name="githubToken" type="password" autocomplete="off" placeholder="${gc().githubToken ? '••••••••' : 'ghp_… or github_pat_…'}">
${hint('Without one, GitHub allows about 60 requests an hour from this server, enough for about 20 scans. A fine-grained token with no permissions at all (public repos only) is enough.')}</fieldset>`),
  '/aliases': (f) => settingsForm('/aliases', `<p>An alias is a short name for a punishment and its reason. Moderators type the short name instead of the whole thing, so the same offence always gets the same punishment.</p>
${aliasRows(f.actionAliases ?? gc().actionAliases)}
${hint('How to write a script is explained under <a href="/commands#scripting">Scripting</a>, and how moderators use aliases under <a href="/commands#aliases">Aliases</a>, in the Documentation.')}`),
  '/voice': (f) => settingsForm('/voice', `<label>Join to Create channels</label>
${picker('jtc', channels(VOICE), f.jtc ?? gc().jtc, true, 'None (off)')}
${hint(`Pick one or more voice channels. When a member joins one of them, the bot makes a new voice channel just for that member and moves them into it.
Nobody else can see the new channel until its creator is inside; from then on it has the same permissions as the channel picked here.
It is deleted when its creator leaves (anyone still inside is disconnected) or when it is empty.
The bot needs the Manage Channels and Move Members permissions.`)}`),
  '/tickets': (f) => settingsForm('/tickets', `<label>Category for ticket channels</label>
${picker('ticketCategory', channels(CATEGORY), f.ticketCategory ?? gc().ticketCategory, false, 'None (no category)')}
${hint(`A ticket is a private channel between one member and staff. Members open one by clicking 🎫 on a ticket panel (below), which works for everyone, even members with no role. Staff with the Manage Channels permission can also type <code>${pre()}open</code>, optionally followed by a subject. <code>${pre()}close</code>, typed inside the ticket by its opener or staff, deletes it, as does the close reaction below.
New tickets are created in the category picked here, named ticket-<i>username</i> after the new-ticket prefix below. "Staff" means every role that has the Moderate Members permission.`)}
<label>Category for pinned tickets</label>
${picker('ticketPinCategory', channels(CATEGORY), f.ticketPinCategory ?? gc().ticketPinCategory, false, 'None (pinning only renames)')}
${hint(`Staff type <code>${pre()}pin</code> inside a ticket to move it here, optionally followed by a new name for it, for example <code>${pre()}pin automod issue, fix later</code>. The ticket stays private and works as before; <code>${pre()}close</code> still deletes it.`)}
<fieldset><legend>New and idle tickets</legend>
<label>New-ticket prefix</label><input name="ticketNewPrefix" maxlength="20" value="${esc(f.ticketNewPrefix ?? ticketSetting(gc(), 'ticketNewPrefix'))}" placeholder="Empty: no prefix">
${hint('Put at the start of a new ticket\'s name, and taken off as soon as anyone other than the opener writes in it, so staff can see which tickets nobody has answered yet. Fluxer lowercases channel names and drops some symbols. Empty turns it off.')}
<label>Close reaction</label><input name="ticketCloseEmoji" maxlength="32" value="${esc(f.ticketCloseEmoji ?? ticketSetting(gc(), 'ticketCloseEmoji'))}" placeholder="Empty: no close reaction">
${hint('A standard emoji the bot reacts with on a new ticket\'s first message; the opener or staff clicking it closes the ticket. Empty turns it off.')}
<div class="row"><div><label>Close if nobody writes in a new ticket within</label><input name="ticketSilentClose" maxlength="20" value="${esc(f.ticketSilentClose ?? ticketSetting(gc(), 'ticketSilentClose'))}" placeholder="off"></div>
<div><label>Close a ticket nobody has written in for</label><input name="ticketIdleClose" maxlength="20" value="${esc(f.ticketIdleClose ?? ticketSetting(gc(), 'ticketIdleClose'))}" placeholder="off"></div></div>
${hint(`${LENGTHS}, for example <code>10m</code> or <code>3d</code>; empty or <code>off</code> turns it off. Any message from a person counts (the opener's too), not the bot's. Closing deletes the ticket, with no warning, like <code>${pre()}close</code>. The bot checks once a minute.`)}
<input type="hidden" name="ticketPinnedCloseForm" value="1"><label style="display:inline"><input type="checkbox" name="ticketPinnedClose" style="width:auto" ${(f.ticketPinnedCloseForm ? f.ticketPinnedClose === 'on' : gc().ticketPinnedClose === true) ? 'checked' : ''}> Pinned tickets close themselves too</label></fieldset>`)
+ `<h2>Ticket panel</h2>
<form method="post" action="/ticket-panel"><input type="hidden" name="guild" value="${esc(gid)}">
<label>Channel</label>${picker('channel', channels(TEXT), f.channel, false, 'Pick a channel')}
<label>Title</label><input name="title" value="${esc(f.title ?? '🎫 Support tickets')}" maxlength="256">
<label>Text</label><textarea name="description" rows="3" maxlength="4000">${esc(f.description ?? 'React with 🎫 to open a private ticket with staff.')}</textarea>
${hint(`Posts a message with a 🎫 reaction. Anyone who clicks it gets a ticket, even members with no role; the bot then removes their reaction so the panel can be used again, which needs the Manage Messages permission. Send as many panels as you like; deleting one in Fluxer turns it off.`)}
<p><button>Send panel</button></p></form>`,
};

/** `ok`: the message reports success (shown after a redirect); otherwise it is an error and `f` refills the form. */
function page(path, msg = '', f = {}, sent = null, ok = false) {
  const loadForm = (ch, id, label) => `<form method="post" action="/load" style="display:inline"><input type="hidden" name="channel" value="${esc(ch)}">
<input type="hidden" name="ref" value="${esc(id)}"><button>${label}</button></form>`;
  const dot = { online: '#2a2', connecting: '#c90', error: '#c22' }[status.state] ?? '#888';
  const unread = path === '/notifications' ? 0 : loadNotifications(gid).filter((n) => !n.read).length; // that page marks them read
  const nav = Object.entries(PAGES).map(([href, name]) => (href === SETTINGS_PAGES[0] ? '<div class="navh">Settings</div>' : '')
    + `<a href="${href}"${href === path ? ' class="on"' : ''}${SETTINGS_PAGES.includes(href) ? ' style="padding-left:1.8em"' : ''}>${name}${href === '/notifications' && unread ? ` <b style="background:#c22;color:#fff;border-radius:1em;padding:0 .5em;font-size:12px">${unread}</b>` : ''}</a>`).join('');
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>${PAGES[path]} · Onyx</title><link rel="icon" type="image/svg+xml" href="/logo-icon.svg"><style>
body{font:15px system-ui;margin:0;background:#16161a;color:#ddd;display:flex;min-height:100vh}
nav{width:190px;flex:none;background:#0f0f12;border-right:1px solid #2a2a30;padding:1em 0;position:sticky;top:0;height:100vh;box-sizing:border-box}
nav h1{font-size:1.3em;margin:0 0 1em;padding:0 1em;display:flex;align-items:center;gap:.5em}
nav h1 img{height:1.5em}nav h1 i{width:.6em;height:.6em;border-radius:50%;background:${dot}}
.picker{position:relative}.picker summary{padding:.5em;background:#222;border:1px solid #444;border-radius:4px;cursor:pointer;list-style:none;min-height:1.2em}
.picker .opts{max-height:16em;overflow:auto;border:1px solid #444;border-top:0;background:#1a1a1f}.picker input[type=search]{margin-top:.3em}
.pick{display:block;margin:0;padding:.3em .5em;cursor:pointer}.pick:hover{background:#26262e}.pick input{width:auto}.pick small{color:#777}.dot{display:inline-block;width:.75em;height:.75em;border-radius:50%;margin-right:.4em;vertical-align:-.05em}
.navh{padding:1em 1em .3em;font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:#666}
nav a{display:block;padding:.6em 1em;color:#aaa;text-decoration:none;border-left:3px solid transparent}
nav a:hover{background:#1c1c22;color:#fff}nav a.on{color:#fff;background:#1f1f27;border-left-color:#5865f2}
main{flex:1;max-width:900px;padding:1em 2em}a{color:#9bf}
input,textarea,select{padding:.5em;font:inherit;width:100%;box-sizing:border-box;background:#222;color:#ddd;border:1px solid #444;border-radius:4px}textarea{resize:vertical}
button{padding:.5em 1em;cursor:pointer;font:inherit;background:#5865f2;color:#fff;border:1px solid transparent;border-radius:4px}
button:hover{filter:brightness(1.15)}button.sec{background:#2a2a30;color:#ddd;border-color:#444}button.danger{background:#2a2a30;color:#f99;border-color:#733}
:focus-visible{outline:2px solid #8b93ff;outline-offset:1px}
form:has([name=type] [value=mention_spam]:checked) .only-kw,form:has([name=type] [value=mention_spam]:checked) .only-mn,form:has([name=type] [value=keyword]:checked) .only-ms,form:has([name=type] [value=keyword]:checked) .only-mn,form:has([name=type] [value=member_name]:checked) .only-ms,form:has([name=type] [value=member_name]:checked) .only-msg{display:none}
.guide{margin:.6em 0}.guide summary{cursor:pointer;padding:.5em 0;font-weight:bold}
.picker summary::after{content:'▾';float:right;color:#888}label{display:block;margin:1em 0 .3em}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{border-bottom:1px solid #333;padding:.4em;text-align:left}
.hint{color:#999;font-size:13px;margin:.25em 0 .8em}h3{font-size:1em;margin:1.4em 0 .3em}
.msg{background:#1d3a2a;padding:.6em;border-radius:4px;position:sticky;top:.5em;z-index:2}.msg.err{background:#4a2224}.row{display:flex;gap:1em}.row>*{flex:1}.card{background:#1c1c22;padding:.5em 1em 1em;border-radius:6px}
fieldset{border:1px solid #444;border-radius:4px;margin-top:1em}
@view-transition{navigation:auto}nav{view-transition-name:nav}main{view-transition-name:main;animation:.25s ease-out both vt-in}
/* main animates itself (works without view transitions, e.g. Firefox); the transition only adds the old page's exit */
::view-transition-old(main){animation:.15s ease-in both vt-out}::view-transition-new(main){animation:none}
@keyframes vt-out{to{opacity:0;transform:translateY(-6px)}}@keyframes vt-in{from{opacity:0;transform:translateY(10px)}}
@media(prefers-reduced-motion:reduce){::view-transition-group(*),::view-transition-old(*),::view-transition-new(*),main{animation:none}}
@media(max-width:700px){body{flex-direction:column}nav{width:auto;height:auto;position:static;display:flex;flex-wrap:wrap;padding:.5em}nav h1{width:100%;margin:0 0 .3em}main{padding:1em}.row{flex-direction:column}}
</style></head><body>
<nav><h1><img src="/logo-icon.svg" alt="">Onyx<i title="${esc(status.state)}"></i></h1>
<label for="community" class="navh" style="margin:0">Community</label><div style="padding:0 1em .5em"><select id="community" onchange="document.cookie='onyx_g='+this.value+';path=/;max-age=31536000;samesite=lax';location.reload()">
${communities().map((g) => `<option value="${esc(g.id)}" ${g.id === gid ? 'selected' : ''}>${esc(g.name)}</option>`).join('') || '<option>None (bot offline)</option>'}</select></div>${nav}</nav>
<main><h1>${PAGES[path]}${COMMUNITY_PAGES.includes(path) && gid ? ` <small style="color:#888;font-weight:normal">· ${esc(communities().find((g) => g.id === gid)?.name)}</small>` : ''}</h1>
${msg ? `<p class="msg${ok ? '' : ' err'}" role="${ok ? 'status' : 'alert'}">${esc(msg)} ${sent ? loadForm(sent.channel, sent.id, 'Edit it') : ''}</p>` : ''}
${sections[path](f)}
</main><script>
// Warn before leaving a long form with unsaved edits.
let dirty=false
addEventListener('input',(e)=>{if(e.target.closest('form[data-guard]'))dirty=true})
addEventListener('submit',(e)=>{if(!e.defaultPrevented)dirty=false;e.target.querySelector('[name=guild]')||e.target.append(Object.assign(document.createElement('input'),{type:'hidden',name:'guild',value:${JSON.stringify(gid)}}))})
addEventListener('beforeunload',(e)=>{if(dirty)e.preventDefault()})
addEventListener('click',(e)=>{
  if(e.target.closest('form[data-guard] button[type=button]'))dirty=true
  // Pickers close on a click outside, and single-choice ones once a choice is clicked (e.detail: not while arrowing with the keyboard).
  for(const p of document.querySelectorAll('details.picker[open]'))if(!p.contains(e.target)||(e.detail&&e.target.closest('.pick')?.querySelector('[type=radio]')))setTimeout(()=>{p.open=false})
})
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

// shortcut: one flash slot for the single admin login; make it per-session if the UI ever gets several users.
let flash = null;
createServer(async (req, res) => {
  if (!authorized(req)) {
    res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="Onyx"' });
    return res.end('Login required');
  }
  const send = (html) => {
    // gzip: the history page is ~85 KB of HTML, a fraction of that compressed (slow connections, phones).
    const gz = /\bgzip\b/.test(req.headers['accept-encoding'] ?? '');
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', ...(gz ? { 'Content-Encoding': 'gzip', Vary: 'Accept-Encoding' } : {}) });
    res.end(gz ? gzipSync(html) : html);
  };
  if (req.method === 'GET' && req.url === '/logo-icon.svg') {
    res.writeHead(200, { 'Content-Type': 'image/svg+xml', 'Cache-Control': 'max-age=86400' });
    return res.end(LOGO);
  }
  // After a successful POST the browser is redirected here, so a refresh never repeats the action.
  const done = (path, msg, sent = null) => { flash = { path, msg, sent }; res.writeHead(303, { Location: path }); res.end(); };
  // The last community picked: the cookie (per browser), else the one saved in config.json (survives cleared cookies).
  // While the bot is still connecting its list is incomplete, so keep the remembered one instead of jumping to the first.
  const pickGuild = (id) => { const all = communities(); gid = all.find((g) => g.id === id)?.id ?? ((status.state !== 'online' && id) || all[0]?.id || ''); };
  const cookie = (n) => new RegExp(`(?:^|;\\s*)${n}=(\\d+)`).exec(req.headers.cookie ?? '')?.[1];
  pickGuild(cookie('onyx_g') ?? cookie('g') ?? config.webGuild); // g: the old cookie name
  if (gid && gid !== config.webGuild && status.state === 'online') { config.webGuild = gid; writeJson(CONFIG_FILE, config); }
  if (req.method === 'GET' && req.url === '/warnings') { res.writeHead(301, { Location: '/history' }); return res.end(); } // old bookmarks
  if (req.method === 'GET' && PAGES[req.url]) {
    const fl = flash?.path === req.url ? flash : null;
    if (fl) flash = null;
    let html = page(req.url, fl?.msg, {}, fl?.sent, true);
    fetchMissingNames().catch((e) => console.error(e)); // unknown usernames: looked up in the background, shown from the next load
    if (req.url === '/notifications') { const l = loadNotifications(gid); if (l.some((n) => !n.read)) saveNotifications(gid, l.map((n) => ({ ...n, read: true }))); } // seen now
    return send(html);
  }
  if (req.method !== 'POST') { res.writeHead(404); return res.end(); }

  // CSRF guard: browsers resend basic-auth creds cross-site, so require same-origin POSTs.
  const origin = req.headers.origin;
  if (origin && new URL(origin).host !== req.headers.host) { res.writeHead(403); return res.end('Bad origin'); }

  try {
    const f = await body(req);
    if (f.guild) gid = communities().some((g) => g.id === f.guild) ? f.guild : ''; // the community the form was shown for, even if another tab switched since
    if (!gid && /^\/(automod|custom|scripts)-/.test(req.url)) return send(page(req.url.match(/^\/[a-z]+/)[0], `Not saved. ${NO_COMMUNITY}`, f));
    if (req.url === '/save') {
      const back = SETTINGS_PAGES.includes(f.page) ? f.page : '/settings';
      const fail = (msg) => send(page(back, `Not saved. ${msg}`, f));
      if (f.aliasRows) { // the Aliases page: rows -> lines
        const { text: t, error } = aliasesFromRows(f.aliasName, f.aliasScript);
        f.actionAliases = error ? f.aliasName.map((n, i) => `${n} = ${f.aliasScript[i] ?? ''}`).join('\n') : t; // a rejected save shows the rows again
        if (error) return fail(error);
      }
      if (!gid && back !== '/settings') return fail(NO_COMMUNITY); // General still saves the token without one
      if ('defaultTimeout' in f && f.defaultTimeout.trim() && !parseDuration(f.defaultTimeout.trim())) return fail('Default timeout must be a duration like 10m, 1h or 1h30m.');
      if (f.purgeRole?.trim() && !/^\d{15,}$/.test(f.purgeRole.trim())) return fail('Normal member role must be a role ID (digits), or blank.');
      if (f.nukeAlert?.trim() && !/^\d{15,}$/.test(f.nukeAlert.trim())) return fail('Anti-nuke alert channel must be a channel ID (digits), or blank.');
      if (f.repoScanAlert?.trim() && !/^\d{15,}$/.test(f.repoScanAlert.trim())) return fail('Repo scan alert channel must be a channel ID (digits), or blank.');
      if (f.repoScanPing?.trim() && !/^\d{15,}$/.test(f.repoScanPing.trim())) return fail('Repo scan role to mention must be a role ID (digits), or blank.');
      for (const [k, what] of [['repoScanMalicious', 'malicious'], ['repoScanDangerous', 'dangerous']]) { const e = badPunishScript(f[k]); if (e) return fail(`Punishment for a ${what} repo: ${e}`); }
      for (const [k, what] of [['ticketSilentClose', 'Close if nobody writes'], ['ticketIdleClose', 'Close a ticket nobody has written in']]) {
        const v = f[k]?.trim();
        if (v && !/^(off|0)$/i.test(v) && !parseDuration(v)) return fail(`${what}: write a length like 10m, 1h or 3d, or leave it empty (off).`);
      }
      if (f.ticketCloseEmoji?.trim() && /[\s<>:]/.test(f.ticketCloseEmoji.trim())) return fail('Close reaction: one standard emoji, such as ❌ (server emojis are not supported).');
      const bad = parseAutoActions(f.autoActions).errors;
      if (bad.length) return fail(`Bad automatic action line(s): ${bad.join(' | ')}. Each line is a number of warnings and an action, e.g. "3 timeout 10m", "5 kick", "7 ban".`);
      const badAction = parseActionAliases(f.actionAliases).errors;
      if (badAction.length) return fail(`Bad alias(es): ${badAction.join(' | ')}. A script is an action and a reason, e.g. "timeout 10m Spamming" or "warn Breaking the rules", optionally with later steps: "timeout 10m Spamming; timeout 1d; ban; expires 30d".`);
      if (f.token?.trim()) config.token = f.token.trim();
      if (f.password) config.password = f.password;
      if (gid) {
        const g = (config.guilds[gid] ??= {});
        if (f.prefix?.trim()) g.prefix = f.prefix.trim();
        for (const k of ['jtc', 'ticketCategory', 'ticketPinCategory', 'ticketNewPrefix', 'ticketCloseEmoji', 'ticketSilentClose', 'ticketIdleClose', 'kickBanMessages', 'autoActions', 'actionAliases', 'purgeRole', 'repoScanAlert', 'repoScanPing', 'repoScanMalicious', 'repoScanDangerous', 'nukeAlert']) if (k in f) g[k] = f[k].trim(); // only fields on the submitted page
        if (f.repoScanForm) g.repoScan = f.repoScan === 'on'; // a checkbox: absent when unticked
        if (f.ownLinksForm) g.ownLinks = f.ownLinks === 'on';
        if (f.ticketPinnedCloseForm) g.ticketPinnedClose = f.ticketPinnedClose === 'on';
        for (const k of ['githubToken', 'virustotalKey']) if (f[k]?.trim()) { if (f[k].trim() === 'clear') delete g[k]; else g[k] = f[k].trim(); } // secrets: empty keeps them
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
      if (!gid) return send(page('/tickets', `Not sent. ${NO_COMMUNITY}`, f));
      const channel = f.channel?.trim();
      if (!/^\d{15,}$/.test(channel ?? '')) return send(page('/tickets', 'Not sent. Pick a channel.', f));
      try {
        const m = await sendTicketPanel(channel, f.title?.trim(), f.description?.trim());
        const g = (config.guilds[gid] ??= {});
        g.ticketPanels = [...(g.ticketPanels ?? []), m.id]; // shortcut: never pruned; a deleted panel's ID just stays harmlessly
        writeJson(CONFIG_FILE, config);
        return done('/tickets', 'Ticket panel sent.');
      } catch (err) {
        return send(page('/tickets', `Send failed: ${err.message}`, f));
      }
    }
    if (req.url === '/load') {
      const { channel, message } = parseMessageRef(f.ref, f.channel);
      if (!channel || !message) return send(page('/messages', 'Give a message link, or a message ID plus its channel.'));
      try {
        return send(page('/messages', '', await loadMessage(channel, message)));
      } catch (err) {
        return send(page('/messages', `Load failed: ${err.message}`));
      }
    }
    if (req.url === '/restart') { await startBot(config); return done('/', 'Bot restarted.'); }
    if (req.url === '/custom-save') {
      const name = f.name?.trim().toLowerCase() ?? '', response = f.response?.trim() ?? '';
      const bad = badName(name, 'command');
      if (bad) return send(page('/custom', bad, f));
      if (!response || response.length > 2000) return send(page('/custom', 'Response must be 1-2000 characters.', f));
      const custom = readJson(CUSTOM_FILE);
      (custom[gid] ??= {})[name] = response;
      writeJson(CUSTOM_FILE, custom);
      return done('/custom', `Saved ${prefix()}${name}.`);
    }
    if (req.url === '/automod-save') {
      const rules = loadRules(gid);
      const existing = rules.findIndex((r) => r.id === f.id);
      const { rule, error } = parseRule(f, existing >= 0 ? f.id : randomBytes(6).toString('hex'));
      if (error) return send(page('/automod', `Not saved. ${error}`, { ...f, id: existing >= 0 ? f.id : '' }));
      if (existing >= 0) rules[existing] = rule; else rules.push(rule);
      saveRules(gid, rules); // read per message by the bot: no restart needed
      return done('/automod', `Saved rule "${rule.name}".`);
    }
    if (req.url === '/automod-json') {
      const { rules, error } = parseRulesJson(f.json ?? '');
      if (error) return send(page('/automod', `Not saved. ${error}`, { json: f.json ?? '' })); // keep what was typed
      saveRules(gid, rules);
      return done('/automod', `Saved ${rules.length} rule(s) from JSON.`);
    }
    if (req.url === '/automod-check-all') {
      const error = startNameCheck(gid, config.guilds[gid] ?? {});
      return error ? send(page('/automod', error)) : done('/automod', 'Started checking every member. The progress below updates by itself; staff alerts go to each rule\'s alert channel.');
    }
    if (req.url === '/automod-delete') {
      saveRules(gid, loadRules(gid).filter((r) => r.id !== f.id));
      return done('/automod', 'Rule deleted.');
    }
    if (req.url === '/scripts-save') {
      const name = f.name?.trim().toLowerCase() ?? '', code = f.code ?? '';
      const bad = badName(name, 'script') ?? (!code.trim() || code.length > 20000 ? 'The code must be 1-20000 characters.' : await checkLua(code));
      if (bad) return send(page('/scripts', `Not saved. ${bad}`, { ...f, name }));
      const scripts = readJson(SCRIPT_FILE);
      (scripts[gid] ??= {})[name] = code;
      writeJson(SCRIPT_FILE, scripts);
      return done('/scripts', `Saved ${prefix()}${name}.`);
    }
    if (req.url === '/scripts-delete') {
      const scripts = readJson(SCRIPT_FILE);
      delete scripts[gid]?.[f.name];
      writeJson(SCRIPT_FILE, scripts);
      return done('/scripts', `Deleted ${prefix()}${f.name}.`);
    }
    if (req.url === '/custom-delete') {
      const custom = readJson(CUSTOM_FILE);
      delete custom[gid]?.[f.name];
      writeJson(CUSTOM_FILE, custom);
      return done('/custom', `Deleted ${prefix()}${f.name}.`);
    }
    res.writeHead(404); res.end();
  } catch (err) {
    console.error(err);
    res.writeHead(500); res.end('Error: ' + err.message);
  }
}).listen(PORT, HOST, () => console.log(`Web UI on http://${HOST}:${PORT}`));

startBot(config);
