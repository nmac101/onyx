// Smoke test: runs moderation commands through the real handler against fake users/server.
// Nothing reaches Fluxer: kicks, bans, timeouts, DMs and replies are only recorded.
import assert from 'node:assert';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { EventEmitter } from 'node:events';
import { join } from 'node:path';

const dir = mkdtempSync(join(tmpdir(), 'onyx-smoke-'));
process.env.ONYX_WARN_FILE = join(dir, 'warnings.json'); // keep the real warnings.json untouched
process.env.ONYX_CUSTOM_FILE = join(dir, 'commands.json');
process.env.ONYX_VOICE_FILE = join(dir, 'voice.json');
process.env.ONYX_TICKET_FILE = join(dir, 'tickets.json');
process.env.ONYX_AUTOMOD_FILE = join(dir, 'automod.json');
process.env.ONYX_PAUSE_FILE = join(dir, 'paused.json');
process.env.ONYX_VIOLATION_FILE = join(dir, 'violations.json');
process.env.ONYX_NOTE_FILE = join(dir, 'notes.json');
process.env.ONYX_ACTION_FILE = join(dir, 'actions.json');
process.env.ONYX_SEEN_FILE = join(dir, 'lastseen.json');
process.env.ONYX_NOTIFY_FILE = join(dir, 'notifications.json');
process.env.ONYX_REST_GAP_MS = '20';
process.env.ONYX_REPOSCAN_FILE = join(dir, 'reposcan.json');
(await import('./watchdog.js')).LIMITS.remove = Infinity; // anti-nuke: only its own test bans enough to matter
process.env.ONYX_NAME_FILE = join(dir, 'usernames.json');
process.env.ONYX_INSIGHT_FILE = join(dir, 'insights.json');
process.env.ONYX_UNDO_FILE = join(dir, 'undo.json');
process.env.ONYX_ROLEADD_FILE = join(dir, 'roleadds.json');
process.env.ONYX_SCRIPT_FILE = join(dir, 'scripts.json');
process.env.ONYX_SCRIPT_TIMEOUT_MS = '300';
writeFileSync(process.env.ONYX_SCRIPT_FILE, JSON.stringify({ '200000000000000001': {
  hi: 'reply("Hi " .. author.name .. " " .. text .. " " .. #args .. " " .. guild.name)',
  warnit: 'local ok, out = warn(args[1], "scripted")\nreply(tostring(ok) .. "|" .. out)',
  loop: 'while true do pcall(function() while true do end end) end',
  boom: 'error("nope")',
  rec: 'run("%rec")',
  sandbox: 'print(io, os.execute, debug, require)\nsend("x", "999999999999999999")',
} }));
writeFileSync(process.env.ONYX_CUSTOM_FILE, JSON.stringify({ '200000000000000001': { rules: 'Be nice.', w: 'shadowed by built-in' }, '200000000000000002': { other: 'Another community only.' } }));
const { handle, pickMessage, parseActionAliases, parseAutoActions, logAudit } = await import('./bot.js');
const voice = await import('./voice.js');
const automod = await import('./automod.js');
const { PermissionFlags: P } = await import('@fluxerjs/core');

const ID = { owner: '100000000000000001', mod: '100000000000000002', user: '100000000000000003', admin: '100000000000000004', bot: '100000000000000009', norole: '100000000000000005', repeat: '100000000000000006', mod2: '100000000000000007', inv: '100000000000000008', gone: '100000000000000099' };
let log;

// An editable channel permission overwrite list that logs changes.
const ows = (list) => ({
  toJSON: () => list.map((o) => ({ ...o })),
  edit: async (id, o) => { log.push(`ow ${id} allow=${o.allow} deny=${o.deny}`); list = [...list.filter((x) => x.id !== id), { id, type: o.type, allow: o.allow, deny: o.deny }]; },
  delete: async (id) => { log.push(`ow ${id} deleted`); list = list.filter((x) => x.id !== id); },
});
// A payload that pings nobody logs as its text; any other object as JSON, so a test sees what it may ping.
const quiet = (t) => (typeof t === 'string' ? t : t?.allowedMentions?.parse?.length === 0 && Object.keys(t.allowedMentions).length === 1 ? t.content : JSON.stringify(t));
const bits = (b) => ({ bitfield: b, has: (x) => (b & x) === x });
const moves = [];
const guild = {
  id: '200000000000000001', name: 'Test Server', ownerId: ID.owner,
  members: {
    resolve: async (id) => members[id] ?? Promise.reject(new Error('Unknown member')),
    fetchMe: async () => members[ID.bot],
    search: async () => ({ members: [], hasMore: false }), // names (%l onyx): nobody by default
  },
  roles: new Map([
    ['200000000000000001', { id: '200000000000000001', permissions: bits(P.SendMessages) }], // @everyone
    ['r-staff', { id: 'r-staff', permissions: bits(P.ModerateMembers) }],
    ['r-member', { id: 'r-member', permissions: bits(P.ViewChannel) }],
  ]),
  client: { rest: { patch: async (route, o) => moves.push([route, o.body]) } }, // channel moves (new tickets to the top), kept out of `log`
  createChannel: async (o) => (log.push(`create ${o.name} type${o.type} in ${o.parentId} topic=${o.topic} ${JSON.stringify(o.permissionOverwrites)}`), { id: 'tick1' }),
  ban: async (id, o) => log.push(`ban ${id} (${o.reason}) purge ${o.deleteMessageSeconds}s`),
  unban: async (id, r) => log.push(`unban ${id} (${r})`),
  bans: [], fetchBans: async () => guild.bans.map((id) => ({ user: { id } })),
};
// #general (everyone sees it): newest first, someone else's, the user's recent one, their 3h-old one.
// #secret: hidden from everyone and no access; #members: only seen via the r-member role.
const ago = (h) => new Date(Date.now() - h * 3600e3);
const msgs = [['m3', ID.mod, ago(0.1)], ['m1', ID.user, ago(0.5)], ['m2', ID.user, ago(3)]]
  .map(([id, author, createdAt]) => [id, { id, author: { id: author }, createdAt }]);
guild.channels = new Map([
  ['c1', { id: 'c1', name: 'general', isTextBased: () => true, messages: { fetch: async () => new Map(msgs) }, bulkDelete: async (ids) => (log.push(`purge ${ids}`), ids),
    permissionOverwrites: ows([{ id: guild.id, type: 0, allow: String(P.ViewChannel), deny: '0' }]) }],
  ['c2', { id: 'c2', name: 'secret', isTextBased: () => true, messages: { fetch: async () => { throw new Error('Missing Access'); } },
    permissionOverwrites: { toJSON: () => [{ id: 'r-member', type: 0, allow: '0', deny: String(P.ViewChannel) }] } }],
  ['500000000000000005', { id: '500000000000000005', name: 'members', isTextBased: () => true, messages: { fetch: async () => new Map(msgs) }, bulkDelete: async (ids) => (log.push(`purge c5 ${ids}`), ids), permissionOverwrites: ows([]) }],
  ['c3', { name: 'voice', isTextBased: () => false }],
]);
function member(id, username, perms, rolePos, able = true) {
  return {
    id, guild, permissions: new Set(perms),
    roles: rolePos ? { cache: [{ position: rolePos }], roleIds: [`3000${rolePos}`] } : { cache: [], roleIds: [] },
    user: { id, username, createDM: async () => ({ send: async (t) => log.push(`dm ${username}: ${t}`) }) },
    moderatable: able, kickable: able, bannable: able, _moderatableWith: () => able,
    timeout: async (ms, r) => log.push(`timeout ${username} ${ms}ms (${r})`),
    kick: async (r) => log.push(`kick ${username} (${r})`),
    async edit(o) { log.push(`nick ${username} ${o.nick}`); this.nick = o.nick; return this; },
  };
}
const members = {
  [ID.owner]: member(ID.owner, 'owner', [], 1),
  [ID.mod]: member(ID.mod, 'mod', [P.ModerateMembers, P.KickMembers, P.BanMembers, P.ManageMessages, P.ManageChannels], 5),
  [ID.user]: member(ID.user, 'user', [], 1),
  [ID.admin]: member(ID.admin, 'admin', [], 9),
  [ID.bot]: member(ID.bot, 'onyx', [], 10),
  [ID.norole]: member(ID.norole, 'norole', [], 0),
  [ID.mod2]: member(ID.mod2, 'mod2', [P.ModerateMembers, P.KickMembers, P.BanMembers, P.ManageChannels], 5),
  [ID.repeat]: member(ID.repeat, 'repeat', [], 1),
  [ID.inv]: member(ID.inv, 'inv', [], 1),
};

/** Send `content` as `from` (optionally replying to `replyTo`); returns what the bot did. */
const openChannels = new Set();
const extraChannels = {}; // more channels the fake client can fetch, by ID (a forum, a ticket with messages)
// `extra`: more message fields (messageReference, referencedMessage); `sources`: messages the bot can fetch, by ID.
const sources = {};
let msgN = 0;
let lastEmbeds = null; // embeds of the last message sent with send()
let channelSend = null; // replaces client.channels.send, e.g. to return a message
const channelNames = {}; // names of the fake open channels
let lastClient = null; // the fake client of the running command, to emit events on
async function run(content, from = ID.mod, replyTo, channelId = 'c-general', opts, extra = {}) {
  log = [];
  const author = { id: from, username: members[from].user.username, bot: false, createDM: () => members[from].user.createDM() };
  await handle({
    content, author, guild, member: members[from],
    referencedMessage: replyTo ? { author: { id: replyTo }, delete: async () => log.push('deleted replied') } : null,
    channelId,
    client: lastClient = Object.assign(new EventEmitter(), { user: { id: ID.bot }, channels: {
      fetch: async (id) => extraChannels[id] ?? (openChannels.has(id) ? { name: channelNames[id], delete: async () => (openChannels.delete(id), log.push(`delete channel ${id}`)), edit: async (o) => (log.push(`edit channel ${id} ${JSON.stringify(o)}`), { name: o.name ?? id }) } : Promise.reject(new Error('Unknown channel'))),
      send: async (id, t) => (channelSend ? channelSend(id, t) : log.push(`send to ${id}: ${quiet(t)}`)),
      fetchMessage: async (c, m) => sources[m] ?? Promise.reject(new Error('Unknown message')),
    } }),
    reply: async (t) => log.push(`reply: ${t}`),
    delete: async () => log.push('deleted'),
    send: async (t) => { if (t?.embeds) lastEmbeds = t.embeds; log.push(`send: ${typeof t === 'object' && t ? t.content : t}`); },
    id: `m${++msgN}`, ...extra,
  }, '%', opts);
  return log;
}
const replied = (l, re) => assert.match(l.at(-1) ?? '', re, JSON.stringify(l, null, 1));
// Success: the result is posted in the channel, then the mod's command message is deleted.
const done = (l, re) => { assert.equal(l.at(-1), 'deleted', JSON.stringify(l, null, 1)); assert.match(l.at(-2) ?? '', re, JSON.stringify(l, null, 1)); };

const cases = [
  ['ignores normal chat', async () => assert.deepEqual(await run('hello'), [])],
  ['ignores members with only @everyone, for every command', async () => {
    for (const c of ['%help', '%rules', `%k ${ID.user}`]) assert.deepEqual(await run(c, ID.norole), [], c);
  }],
  ['%r / %ra / %rr: role info, a user\'s roles, give and take roles, undo', async () => {
    const trusted = { id: '300000000000000077', name: 'Trusted', position: 2, color: 0xff0000, permissions: bits(P.SendMessages) };
    const boss = { id: '300000000000000078', name: 'Boss', position: 7, permissions: bits(P.Administrator) };
    guild.roles.set(trusted.id, trusted).set(boss.id, boss);
    const u = members[ID.user], saved = u.roles;
    const ids = [];
    u.roles = { get roleIds() { return ids; }, get cache() { return ids.map((id) => guild.roles.get(id)); },
      add: async (id) => (log.push(`add ${id}`), ids.push(id)), remove: async (id) => (log.push(`remove ${id}`), ids.splice(ids.indexOf(id), 1)) };
    members[ID.mod].permissions.add(P.ManageRoles);
    try {
      done(await run('%r trus'), /Trusted.*\n.*#ff0000.*Position: 2[\s\S]*SendMessages/);
      done(await run('%role boss'), /Administrator \(all\)/);
      done(await run('%r'), /role\(s\).*Boss, Trusted/);
      replied(await run('%r nope'), /No role matches/);
      done(await run(`%ra${ID.user} trusted`), /Gave \*\*Trusted\*\* to \*\*user/);
      assert.deepEqual(ids, [trusted.id]);
      await run(`%l ${ID.user}`); // %l's card says who gave each role
      assert.equal(lastEmbeds[0].fields.find((f) => f.name.startsWith('Roles')).value, `<@&${trusted.id}> by <@${ID.mod}>`);
      replied(await run(`%r a ${ID.user} Trusted`), /already has/);
      done(await run(`%r ${ID.user}`), /user\*\* has 1 role\(s\): Trusted/);
      done(await run('%r', ID.mod, ID.user), /user\*\* has 1 role/); // as a reply
      replied(await run(`%ra ${ID.user} boss`), /above your highest role/);
      assert.deepEqual(await run(`%ra ${ID.user} trusted`, ID.mod2), ['deleted']); // no Manage Roles: silently deleted
      done(await run(`%role remove <@${ID.user}> <@&${trusted.id}>`), /Took \*\*Trusted\*\* from/);
      assert.deepEqual(ids, []);
      replied(await run('%u'), /Gave \*\*Trusted\*\* back to/); // %u deletes, then posts
      assert.deepEqual(ids, [trusted.id]);
      done(await run(`%rr${ID.user} Trusted`), /Took/);
      // Several at once: commas, or mentions/IDs with spaces; the ones that can't be done are listed, the rest still happen.
      const helper = { id: '300000000000000079', name: 'Helper Team', position: 1, permissions: 0n };
      guild.roles.set(helper.id, helper);
      done(await run(`%ra ${ID.user} trusted, helper team`), /Gave \*\*Trusted\*\*, \*\*Helper Team\*\* to \*\*user/);
      assert.deepEqual(ids, [trusted.id, helper.id]);
      replied(await run('%u'), /Took \*\*Trusted, Helper Team\*\* from/); // one %u undoes them all
      assert.deepEqual(ids, []);
      done(await run(`%ra ${ID.user} <@&${trusted.id}> ${helper.id}`), /Gave \*\*Trusted\*\*, \*\*Helper Team\*\*/);
      const l = await run(`%rr ${ID.user} trusted, boss, nope`);
      done(l, /Took \*\*Trusted\*\* from \*\*user\*\*\.\n❌ \*\*Boss\*\* is equal to or above your highest role\.\n❌ No role matches `nope`/);
      assert.deepEqual(ids, [helper.id]);
      replied(await run(`%rr ${ID.user} trusted, nope`), /^reply: ❌ \*\*user\*\* doesn't have \*\*Trusted\*\*\.\n❌ No role matches/); // nothing done: just the errors
      // Role grants: mod2 has no Manage Roles, but its role may give Trusted (and only that).
      guild.roles.set('30005', { id: '30005', name: 'Helpers', position: 5, permissions: 0n });
      const grants = { roleGrants: 'Helpers: Trusted' };
      done(await run(`%ra ${ID.user} trusted`, ID.mod2, null, 'c1', grants), /Gave \*\*Trusted\*\* to/);
      done(await run(`%rr ${ID.user} trusted`, ID.mod2, null, 'c1', grants), /Took \*\*Trusted\*\* from/);
      replied(await run(`%ra ${ID.user} helper team`, ID.mod2, null, 'c1', grants), /can't give \*\*Helper Team\*\*: you don't have Manage Roles/);
      assert.deepEqual(await run(`%ra ${ID.user} trusted`, ID.mod2, null, 'c1', { roleGrants: 'Mods: Trusted' }), ['deleted']); // not their role: as before
      assert.deepEqual(await run(`%k ${ID.user}`, ID.norole, null, 'c1', grants), []); // grants are only for %ra / %rr
      const { parseGrants } = await import('./roles.js');
      assert.deepEqual(parseGrants(guild, 'Helpers: Trusted, nope\nbad line').errors, ['"Helpers: Trusted, nope": no role matches "nope"', '"bad line": write the giver role, a colon, then the roles it may give']);
      guild.roles.delete('30005');
      guild.roles.delete(helper.id);
    } finally {
      u.roles = saved;
      members[ID.mod].permissions.delete(P.ManageRoles);
      guild.roles.delete(trusted.id); guild.roles.delete(boss.id);
    }
  }],
  ['unknown commands get a ❓, and do nothing else', async () => {
    const extra = { react: async (e) => log.push(`react ${e}`), removeReaction: async () => {} };
    const q = async (c, from = ID.user) => (await run(c, from, null, 'c-general', undefined, extra)).filter((x) => x !== 'react 👀'); // 👀: while any command runs
    for (const c of ['%x', '%constructor', '%toString', '%__proto__']) assert.deepEqual(await q(c), ['react ❓'], c);
    for (const c of ['%', '%x -s']) assert.deepEqual(await q(c), [], c); // no command name; silent
    assert.deepEqual(await q('%x', ID.norole), []); // members with no role: ignored
    assert.deepEqual(await q('%rules'), ['send: Be nice.']); // a custom command: no ❓
  }],
  ['botRoles: only those roles (and the owner) get answers; staff commands still need their permission', async () => {
    const opts = { botRoles: '300000000000000001' };
    assert.deepEqual(await run('%rules', ID.user, null, 'c-general', opts), []); // a role, but not a listed one
    const u = members[ID.user], roles = u.roles;
    u.roles = { ...roles, roleIds: ['300000000000000001'] };
    try { assert.deepEqual(await run('%rules', ID.user, null, 'c-general', opts), ['send: Be nice.']); } finally { u.roles = roles; }
    assert.deepEqual(await run('%rules', ID.owner, null, 'c-general', opts), ['send: Be nice.']); // the owner always
    assert.deepEqual(await run('%rules', ID.user, null, 'c-general', { botRoles: '' }), ['send: Be nice.']); // none picked: any role
  }],
  ['custom command posts its response, for any role', async () => {
    assert.deepEqual(await run('%rules', ID.user), ['send: Be nice.']);
    assert.deepEqual(await run('%RULES extra words', ID.user), ['send: Be nice.']);
    assert.deepEqual(await run('%other', ID.user), []); // another community's command
  }],
  ['custom scripts: context, a command function as the caller (with their permissions), errors, timeout, depth, sandbox', async () => {
    assert.deepEqual(await run('%hi a b', ID.user), ['reply: Hi user a b 2 Test Server']);
    let l = await run(`%warnit ${ID.inv}`);
    assert.match(l.at(-1), /^reply: true\|⚠️ Warned \*\*inv\*\* \(warning #1\): scripted$/, JSON.stringify(l));
    assert(l.includes(`dm inv: ⚠️ You were warned in **Test Server**: scripted`), l);
    assert.deepEqual(await run(`%warnit ${ID.inv}`, ID.user), ['deleted', 'reply: false|']); // no permission: not done
    assert.deepEqual(await run(`%dw ${ID.inv}`).then((x) => x.at(-2)), 'send: 🗑️ Deleted all 1 warning(s) of **inv**.');
    assert.deepEqual(await run('%boom', ID.user), ['reply: ❌ `%boom` failed: line 1: nope']);
    assert.deepEqual(await run('%loop', ID.user), ['reply: ❌ `%loop` failed: script timed out']);
    assert.deepEqual(await run('%rec', ID.user), ['reply: ❌ `%rec`: scripts can only run each other 3 deep.']);
    assert.deepEqual(await run('%sandbox', ID.user), ['send: nil\tnil\tnil\tnil', 'reply: ❌ `%sandbox` failed: send: that channel is not in this server']);
    assert.deepEqual(await run('%hi', ID.norole), []);
    replied(await run('%help', ID.user), /`%hi`/);
  }],
  ['every command has its own Lua function', async () => {
    const { COMMANDS, LUA_OTHER } = await import('./bot.js');
    const names = [...Object.values(COMMANDS).map((c) => c.lua), ...Object.values(LUA_OTHER)];
    assert(names.every((n) => /^[a-z_]+$/.test(n ?? '')), names);
    assert.equal(new Set(names).size, names.length, names);
  }],
  ['%h is %help', async () => assert.deepEqual(await run('%H', ID.user), await run('%help', ID.user))],
  ['help lists built-in and custom commands', async () => {
    const l = await run('%HELP', ID.user);
    assert.equal(l.length, 1, l);
    replied(l, /%k <user> \[reason\]/);
    replied(l, /`%rules`/);
    assert.doesNotMatch(l[0], /Custom:.*`%w`/); // shadowed by the built-in
    assert.doesNotMatch(l[0], /%other/); // another community's
  }],
  ['built-in beats a custom command of the same name', async () => assert.deepEqual(await run('%w', ID.user), ['deleted'])],
  ['deletes the command, silently, without permission', async () => assert.deepEqual(await run(`%k ${ID.mod}`, ID.user), ['deleted'])],
  ['shows usage without a target', async () => replied(await run('%k'), /Usage/)],
  ['warns by ID, DMs and saves it', async () => {
    const l = await run(`%w ${ID.user} spamming`);
    assert.match(l[0], /^dm user: .*spamming/);
    done(l, /Warned \*\*user\*\* \(warning #1\): spamming/);
    assert.equal(JSON.parse(readFileSync(process.env.ONYX_WARN_FILE))[`${guild.id}:${ID.user}`].length, 1);
  }],
  ['warn by reply deletes the replied-to message', async () => {
    const l = await run('%w links', ID.mod, ID.user);
    assert(l.includes('deleted replied'), l);
    done(l, /Warned/);
  }],
  ['timeout, kick, ban and %a by reply delete the replied-to message too', async () => {
    const opts = { actionAliases: 's = timeout 10m Spamming' };
    for (const c of ['%t 1m x', '%k x', '%b x', '%a s', '%as']) assert((await run(c, ID.mod, ID.user, 'c1', opts)).includes('deleted replied'), c);
    assert(!(await run(`%t ${ID.user} 1m x`, ID.mod, ID.admin, 'c1')).includes('deleted replied')); // someone else's message
  }],
  ['a typed user ignores the reply: the replied-to message is kept, even when it is theirs', async () => {
    assert(!(await run(`%w ${ID.user} links`, ID.mod, ID.admin)).includes('deleted replied'));
    for (const c of [`%t ${ID.user} 1m x`, `%a ${ID.user} s`, `%a s ${ID.user}`]) {
      const l = await run(c, ID.mod, ID.user, 'c1', { actionAliases: 's = timeout 10m Spamming' });
      assert(!l.includes('deleted replied'), `${c} ${l}`);
      assert(l.some((x) => /timeout user/.test(x)), `${c} ${l}`);
    }
  }],
  ['a reply to the bot\'s %l log acts on the user it shows, and keeps the log', async () => {
    const log0 = { author: { id: ID.bot }, content: `📋 **<@${ID.user}>** in **Test Server**: 0 warning(s), 0 other action(s), 0 note(s)`, delete: async () => log.push('deleted log') };
    const l = await run('%t 1h spam', ID.mod, null, 'c1', undefined, { referencedMessage: log0 });
    assert(l.includes('timeout user 3600000ms (mod: spam)'), l);
    assert(!l.includes('deleted log'), l);
    replied(await run('%t 1h spam', ID.mod, null, 'c1', undefined, { referencedMessage: { ...log0, content: 'hello' } }), /Nice try/); // any other bot message: still the bot
  }],
  ['%l alone in a ticket shows its opener; elsewhere it needs a user', async () => {
    writeFileSync(process.env.ONYX_TICKET_FILE, JSON.stringify({ tickL: { owner: ID.user, guild: guild.id } }));
    try {
      done(await run('%l', ID.mod, null, 'tickL'), new RegExp(`📋 \\*\\*<@${ID.user}>\\*\\*`));
      replied(await run('%l', ID.mod, null, 'c1'), /Usage/);
    } finally { writeFileSync(process.env.ONYX_TICKET_FILE, '{}'); }
  }],
  ['-dm: the result goes to the DMs of whoever typed it; closed DMs are reported in the channel', async () => {
    writeFileSync(process.env.ONYX_TICKET_FILE, JSON.stringify({ tickL: { owner: ID.user, guild: guild.id } }));
    const user = members[ID.mod].user, dm0 = user.createDM, got = [];
    user.createDM = async () => ({ send: async (t) => got.push(typeof t === 'string' ? t : t.content) });
    try {
      const l = await run('%l -dm', ID.mod, null, 'tickL');
      assert.deepEqual(l, ['deleted'], l); // nothing in the ticket but the command's deletion
      assert.match(got[0], new RegExp(`^📋 \\*\\*<@${ID.user}>\\*\\*`));
      user.createDM = async () => { throw new Error('closed'); };
      assert.deepEqual(await run('%l --dm', ID.mod, null, 'tickL'), [`send: ❌ <@${ID.mod}>, I couldn't DM you: allow DMs from this server's members and try again.`, 'deleted']);
    } finally { user.createDM = dm0; writeFileSync(process.env.ONYX_TICKET_FILE, '{}'); }
  }],
  ['role givers: from the audit log live (not Onyx\'s own) and once from its history, Onyx\'s grants credited to the mod', async () => {
    const ra = await import('./roleadds.js');
    const T = (ms) => String((BigInt(ms) - 1420070400000n) << 22n); // a snowflake at that time
    const now = Date.now(), client = { user: { id: ID.bot } };
    ra.onAuditRoles({ id: T(now), actionType: 25, userId: ID.admin, targetId: ID.user2 ?? '9', changes: [{ key: 'roles', oldValue: ['a'], newValue: ['a', 'b'] }] }, guild, client);
    ra.onAuditRoles({ id: T(now), actionType: 25, userId: ID.bot, targetId: '9', changes: [{ key: 'roles', oldValue: [], newValue: ['c'] }] }, guild, client); // ours: noted by %ra itself
    assert.deepEqual(Object.keys(ra.roleGivers(guild.id, ID.user2 ?? '9')), ['b']);
    writeFileSync(process.env.ONYX_UNDO_FILE, JSON.stringify({ [`${guild.id}:${ID.mod}`]: [{ action: 'ra', target: '8', roles: ['r1'], msg: T(now - 5000) }] }));
    const pages = [[{ id: T(now - 1000), action_type: 25, user_id: ID.bot, target_id: '8', changes: [{ key: 'roles', old_value: [], new_value: ['r1'] }] },
      { id: T(now - 9000), action_type: 25, user_id: ID.admin, target_id: '8', changes: [{ key: 'roles', old_value: [], new_value: ['r2'] }] }]];
    const calls = [], c2 = { ...client, rest: { get: async (u) => (calls.push(u), { audit_log_entries: pages.shift() ?? [] }) } };
    await ra.backfillRoles(guild, c2);
    assert.deepEqual(Object.fromEntries(Object.entries(ra.roleGivers(guild.id, '8')).map(([k, v]) => [k, v.by])), { r1: ID.mod, r2: ID.admin });
    await ra.backfillRoles(guild, c2); // once per community
    assert.equal(calls.length, 1);
    assert.match(calls[0], /action_type=25&limit=100$/);
    writeFileSync(process.env.ONYX_UNDO_FILE, '{}');
  }],
  ['times out by reply', async () => {
    const l = await run('%m 1h30m flooding', ID.mod, ID.user);
    assert(l.includes('timeout user 5400000ms (mod: flooding)'), l);
    done(l, /Timed out/);
  }],
  ['timeout without a duration uses the default (10m, or from Settings)', async () => {
    let l = await run(`%m ${ID.user} rude`);
    assert(l.includes('timeout user 600000ms (mod: rude)'), l);
    assert(l.some((x) => x.startsWith('dm user: 🔇 You were timed out in **Test Server** for 10m: rude')), l);
    l = await run(`%m ${ID.user}`, ID.mod, null, 'c-general', { defaultTimeout: '1h' });
    assert(l.includes('timeout user 3600000ms (mod: No reason provided)'), l);
  }],
  ['kicks: DM first, then kick', async () => {
    const l = await run(`%k <@${ID.user}> bye`);
    assert.deepEqual(l.slice(0, 3), ['dm user: 👢 You were kicked from **Test Server**: bye', 'kick user (mod: bye)', 'purge m1']);
    done(l, /^send: 👢 Kicked \*\*user\*\*: bye$/);
  }],
  ['bans a user not in the server', async () => {
    const l = await run(`%b ${ID.gone} raid`);
    assert(l.includes(`ban ${ID.gone} (mod: raid) purge 7200s`), l);
    done(l, /^send: 🔨 Banned \*\*\d+\*\*: raid$/);
  }],
  ['unbans a user not in the server', async () => {
    const l = await run(`%ub ${ID.gone} appeal`);
    assert(l.includes(`unban ${ID.gone} (mod: appeal)`), l);
    done(l, /Unbanned/);
  }],
  ['unban refuses a member', async () => replied(await run(`%ub ${ID.user}`), /not banned/)],
  ['unban needs Ban Members', async () => assert.deepEqual(await run(`%ub ${ID.gone}`, ID.user), ['deleted'])],
  ['kick refuses a user not in the server', async () => replied(await run(`%k ${ID.gone}`), /not in this server/)],
  ['refuses self', async () => replied(await run(`%b ${ID.mod}`), /moderate yourself/)],
  ['refuses the bot', async () => replied(await run(`%b ${ID.bot}`), /Nice try/)],
  ['refuses higher role', async () => replied(await run(`%k ${ID.admin}`), /above you/)],
  ['refuses the server owner', async () => replied(await run(`%k ${ID.owner}`), /above you/)],
  ['reports when the bot cannot act', async () => {
    members[ID.user].kickable = false;
    try { replied(await run(`%k ${ID.user}`), /I can't do that/); } finally { members[ID.user].kickable = true; }
  }],
  ['ticket: %open needs Manage Channels; opens a private channel for the opener and staff, one at a time', async () => {
    assert.deepEqual(await run('%open help', ID.user), ['deleted']); // members use the panel
    assert.deepEqual(await run('%open help', ID.norole), []);
    members[ID.user].permissions.add(P.ManageChannels);
    try {
    const l = await run('%open my account is broken', ID.user, null, 'c-general', { ticketCategory: 'cat-t' });
    const ACCESS = String(P.ViewChannel | P.SendMessages | P.ReadMessageHistory | P.AttachFiles);
    const ow = [{ id: guild.id, type: 0, allow: '0', deny: String(P.ViewChannel) }, { id: 'r-staff', type: 0, allow: ACCESS, deny: '0' }, { id: ID.user, type: 1, allow: ACCESS, deny: '0' }];
    assert.deepEqual(l.slice(0, 2), [`create 🔴・user type0 in cat-t topic=my account is broken ${JSON.stringify(ow)}`, `send to tick1: 🎫 <@${ID.user}> opened a ticket: my account is broken\nStaff will be with you soon. Use \`%close\` here, or react below with ✅ to close it as completed, or ❌ to close it as not planned. Staff can react with 🚨 to ask another staff member to take a look.`]);
    replied(l, /Ticket opened: <#tick1>/);
    assert.deepEqual(moves.at(-1), [`/guilds/${guild.id}/channels`, [{ id: 'tick1', preceding_sibling_id: null }]]); // top of the category
    openChannels.add('tick1');
    replied(await run('%open again', ID.user), /already have an open ticket/);
    } finally { members[ID.user].permissions.delete(P.ManageChannels); }
  }],
  ['ticket: 🔴・ until someone other than the opener writes in it, then ⚫・', async () => {
    channelNames.tick1 = '🔴・ticket-user';
    assert.equal(JSON.parse(readFileSync(process.env.ONYX_TICKET_FILE)).tick1.replied, false);
    assert.deepEqual(await run('still broken', ID.user, null, 'tick1'), []); // the opener: still new
    let l = await run('hi, looking now', ID.mod, null, 'tick1');
    assert.deepEqual(l, ['edit channel tick1 {"name":"⚫・ticket-user","reason":"Ticket answered"}']);
    assert.equal(JSON.parse(readFileSync(process.env.ONYX_TICKET_FILE)).tick1.replied, true);
    channelNames.tick1 = '⚫・ticket-user';
    assert.deepEqual(await run('more', ID.mod2, null, 'tick1'), []); // once only
    assert.deepEqual(await run('hello', ID.mod, null, 'c-general'), []); // not a ticket
    delete channelNames.tick1;
  }],
  ['ticket: %pin (staff) moves it to the pinned category and renames it', async () => {
    replied(await run('%pin x', ID.mod, null, 'c-general'), /not a ticket/);
    replied(await run('%pin x', ID.user, null, 'tick1'), /Only staff can pin/); // the opener isn't staff
    replied(await run('%pin', ID.mod, null, 'tick1'), /Give the ticket a new name/); // nothing to do
    let l = await run('%pin automod issue, fix later', ID.mod, null, 'tick1', { ticketPinCategory: 'cat-pin' });
    assert.equal(l[0], 'edit channel tick1 {"name":"automod issue, fix later","parentId":"cat-pin","reason":"Ticket pinned by mod"}');
    replied(l, /📌 Ticket pinned, renamed to \*\*automod issue, fix later\*\*\./);
    assert.equal(JSON.parse(readFileSync(process.env.ONYX_TICKET_FILE)).tick1.pinned, true);
    l = await run('%pin', ID.mod, null, 'tick1', { ticketPinCategory: 'cat-pin' }); // move only
    assert.equal(l[0], 'edit channel tick1 {"parentId":"cat-pin","reason":"Ticket pinned by mod"}');
    replied(await run('%pin later', ID.mod, null, 'tick1'), /📌 Ticket pinned, renamed to \*\*later\*\*\./); // no category: rename only
    channelNames.tick1 = '⚫・user'; // the status emoji stays
    try {
      l = await run('%pin later', ID.mod, null, 'tick1');
      assert.equal(l[0], 'edit channel tick1 {"name":"⚫・later","reason":"Ticket pinned by mod"}');
      channelNames.tick1 = '🟡・user';
      assert.equal((await run('%pin 🔴・later', ID.mod, null, 'tick1'))[0], 'edit channel tick1 {"name":"🟡・later","reason":"Ticket pinned by mod"}'); // a typed one is replaced
    } finally { delete channelNames.tick1; }
  }],
  ['ticket: only the opener or staff can close it, and only in a ticket', async () => {
    replied(await run('%c', ID.user, null, 'c-general'), /not a ticket/); // %c = %close
    replied(await run('%close', ID.admin, null, 'tick1'), /Only the opener or staff/);
    assert.deepEqual(await run('%CLOSE', ID.mod, null, 'tick1'), ['delete channel tick1']);
    assert.deepEqual(JSON.parse(readFileSync(process.env.ONYX_TICKET_FILE)), {});
  }],
  ['ticket transcripts: closing saves a forum post with a .txt of every message (paged); if that fails it stays open', async () => {
    const T = () => JSON.parse(readFileSync(process.env.ONYX_TICKET_FILE)), t0 = Date.parse('2026-11-25T12:00:00Z');
    const msgs = Array.from({ length: 150 }, (_, i) => ({ id: `m${1000 + i}`, author: i % 2 ? { id: ID.mod, username: 'mod' } : { id: ID.user, username: 'user' }, content: `line ${i}`, createdAt: new Date(t0 + i * 1000),
      attachments: new Map(i === 3 ? [['a', { filename: 'shot.png', url: 'https://cdn/shot.png' }]] : []), embeds: i === 4 ? [{ title: 'Embed', description: 'text' }] : [] }));
    const fetches = [];
    const ticket = { name: '🆕・ticket-user', delete: async () => log.push('delete channel tick2'), messages: { fetch: async ({ limit, before }) => {
      fetches.push(before ?? null);
      const older = msgs.filter((m) => !before || m.createdAt < msgs.find((x) => x.id === before).createdAt).reverse().slice(0, limit); // newest first, like Fluxer
      return new Map(older.map((m) => [m.id, m]));
    } } };
    const posts = [];
    writeFileSync(process.env.ONYX_TICKET_FILE, JSON.stringify({ tick2: { owner: ID.user, guild: guild.id, subject: 'my account', at: new Date(t0).toISOString(), newPrefix: '🆕・' } }));
    Object.assign(extraChannels, { tick2: ticket });
    try {
      const opts = { ticketTranscriptForum: 'forum1' };
      replied(await run('%close', ID.mod, null, 'tick2', opts), /Couldn't save the transcript \(the transcript channel is gone or is not a forum\), so the ticket stays open/);
      assert(T().tick2, 'still open');
      extraChannels.forum1 = { threads: { createPost: async (o) => posts.push(o) } };
      assert.deepEqual(await run('%close', ID.mod, null, 'tick2', opts), ['delete channel tick2']);
      assert.deepEqual(fetches.slice(-2), [null, 'm1050']); // 100, then the 50 before the oldest of those
      assert.deepEqual(T(), {});
      const [p] = posts, text = p.message.files[0].data.toString();
      assert.equal(p.name, 'ticket-user');
      assert.deepEqual(p.message.allowedMentions, { parse: [] });
      assert.match(p.message.content, new RegExp(`^🎫 \\*\\*ticket-user\\*\\* by <@${ID.user}>: my account\\nOpened <t:\\d+:f>, closed <t:\\d+:f> by <@${ID.mod}>\\. 150 message\\(s\\)\\.$`));
      assert.equal(p.message.files[0].name, 'ticket-user.txt');
      assert(text.startsWith(`Ticket: #ticket-user\nSubject: my account\nOpened by: user (${ID.user}) at 2026-11-25 12:00:00 UTC\nClosed by: mod (${ID.mod}) at `), text.slice(0, 300));
      assert(text.includes('\nMessages: 150\n\n[2026-11-25 12:00:00 UTC] user: line 0\n[2026-11-25 12:00:01 UTC] mod: line 1\n'), text.slice(0, 400));
      assert(text.includes('mod: line 3\n    attachment: shot.png https://cdn/shot.png\n[2026-11-25 12:00:04 UTC] user: line 4\n    embed: Embed - text\n'), text);
      assert(text.trimEnd().endsWith('mod: line 149'));
      // Only the bot's welcome in it: closes without a transcript post.
      const real = msgs.splice(0, msgs.length, { id: 'm1', author: { id: 'bot', username: 'Onyx', bot: true }, content: 'welcome', createdAt: new Date(t0), attachments: new Map(), embeds: [] });
      writeFileSync(process.env.ONYX_TICKET_FILE, JSON.stringify({ tick2: { owner: ID.user, guild: guild.id } }));
      assert.deepEqual(await run('%close', ID.mod, null, 'tick2', opts), ['delete channel tick2']);
      assert.equal(posts.length, 1);
      msgs.splice(0, msgs.length, ...real);
      // Closing by itself: a failed transcript keeps it open and says so once, not every minute.
      const { closeIdleTickets } = await import('./tickets.js');
      const said = [], client = { channels: { fetch: async (id) => (id === 'tick2' ? ticket : null), send: async (id, t) => said.push(`${id}: ${t}`) } };
      writeFileSync(process.env.ONYX_TICKET_FILE, JSON.stringify({ tick2: { owner: ID.user, guild: guild.id, at: new Date(t0).toISOString(), lastAt: new Date(t0).toISOString(), spoken: true } }));
      for (let i = 0; i < 2; i++) await closeIdleTickets(client, { [guild.id]: { ticketTranscriptForum: 'nope', ticketIdleClose: '1d' } }, t0 + 2 * 864e5);
      assert.equal(said.length, 1, said);
      assert.match(said[0], /^tick2: ❌ Couldn't save the transcript/);
      assert(T().tick2.transcriptError);
      // No forum set: just closes, as before.
      writeFileSync(process.env.ONYX_TICKET_FILE, JSON.stringify({ tick2: { owner: ID.user, guild: guild.id } }));
      assert.deepEqual(await run('%close', ID.user, null, 'tick2'), ['delete channel tick2']);
      // %c <reason> by staff: closes it and DMs the reason to the opener; the opener's own reason isn't DMed back.
      writeFileSync(process.env.ONYX_TICKET_FILE, JSON.stringify({ tick2: { owner: ID.user, guild: guild.id } }));
      assert.deepEqual(await run('%c noted, thank you', ID.mod, null, 'tick2'), ['delete channel tick2', 'dm user: 🎫 Your ticket in **Test Server** was closed: noted, thank you']);
      writeFileSync(process.env.ONYX_TICKET_FILE, JSON.stringify({ tick2: { owner: ID.user, guild: guild.id } }));
      assert.deepEqual(await run('%c all sorted', ID.user, null, 'tick2'), ['delete channel tick2']);
      assert.equal(posts.length, 1);
    } finally { delete extraChannels.tick2; delete extraChannels.forum1; writeFileSync(process.env.ONYX_TICKET_FILE, '{}'); }
  }],
  ['custom kick/ban messages: shared, placeholders incl. {action} filled, one picked at random', async () => {
    const l = await run(`%k ${ID.user} spam`, ID.mod, null, 'c-general', { kickBanMessages: '\n  {user} was {action} by {mod} ({reason})  \n' });
    done(l, /^send: user was kicked by mod \(spam\)$/);
    done(await run(`%b ${ID.gone} raid`, ID.mod, null, 'c-general', { kickBanMessages: '{action}: {user}' }), /^send: banned: \d+$/);
    const b = await run(`%b ${ID.gone} raid`, ID.mod, null, 'c-general', { kickBanMessages: '' });
    done(b, /^send: 🔨 Banned \*\*\d+\*\*: raid$/); // blank = default
    const seen = new Set();
    for (let i = 0; i < 200; i++) seen.add(pickMessage('a {user}\nb {user}\nc {user}', 'x', { user: 'u' }));
    assert.deepEqual([...seen].sort(), ['a u', 'b u', 'c u']);
    assert.equal(pickMessage('{user}: {reason}', 'x', { user: '{reason}', reason: 'r' }), '{reason}: r'); // no double substitution
  }],
  ['automatic actions: parses rules and rejects bad lines', async () => {
    assert.deepEqual(parseAutoActions(' 3 mute 10m\n\n5 MUTE 1h30m\n7 ban '), { rules: [
      { count: 3, action: 'timeout', ms: 600000, dur: '10m' }, { count: 5, action: 'timeout', ms: 5400000, dur: '1h30m' }, { count: 7, action: 'ban', ms: null, dur: undefined },
    ], errors: [] });
    assert.deepEqual(parseAutoActions('3 mute\n4 kick 10m\n0 ban\nban 3\n2 kick').errors, ['3 mute', '4 kick 10m', '0 ban', 'ban 3']);
  }],
  ['automatic actions: run when a warning hits the exact count', async () => {
    const opts = { autoActions: '2 mute 10m\n3 kick' };
    const w = () => run(`%w ${ID.repeat} spam`, ID.mod, null, 'c-general', opts);
    let l = await w();
    assert(!l.some((x) => /^timeout|^kick/.test(x)), l);
    l = await w();
    assert(l.includes('timeout repeat 600000ms (Automatic: 2 warnings)'), l);
    done(l, /warning #2\): spam\n🔇 Automatically timed out for 10m \(2 warnings\)\.$/);
    l = await w();
    assert(l.includes('kick repeat (Automatic: 3 warnings)'), l);
    done(l, /Automatically kicked/);
    members[ID.repeat].kickable = false;
    try { done(await run(`%w ${ID.repeat} x`, ID.mod, null, 'c-general', { autoActions: '4 kick' }), /Couldn't apply the automatic kick/); }
    finally { members[ID.repeat].kickable = true; }
  }],
  ['aliases as a reason: alias reason (and %m duration), but the command\'s own action', async () => {
    const opts = { actionAliases: 's = mute 1h Spamming\nAD = ban Advertising other servers' };
    let l = await run(`%w ${ID.user} S`, ID.mod, null, 'c-general', opts);
    assert(!l.some((x) => x.startsWith('timeout')), l); // warn stays a warn
    done(l, /Warned.*: Spamming$/);
    done(await run(`%w ${ID.user} s again`, ID.mod, null, 'c-general', opts), /: s again$/); // whole reason only
    assert((await run(`%k ${ID.user} ad`, ID.mod, null, 'c-general', opts)).includes('kick user (mod: Advertising other servers)'));
    assert((await run(`%m ${ID.user} s`, ID.mod, null, 'c-general', opts)).includes('timeout user 3600000ms (mod: Spamming)'));
    assert((await run(`%m ${ID.user} 5m s`, ID.mod, null, 'c-general', opts)).includes('timeout user 300000ms (mod: Spamming)'));
  }],
  ['%a: runs the alias action with its duration and reason', async () => {
    const opts = { actionAliases: 's = mute 10m Spamming\nX! = ban Serious NSFW content\nr = warn Be respectful' };
    let l = await run(`%a ${ID.user} s`, ID.mod, null, 'c-general', opts);
    assert(l.includes('timeout user 600000ms (mod: Spamming)'), l);
    done(l, /Timed out \*\*user\*\*.*: Spamming$/);
    l = await run(`%a s <@${ID.user}> again`, ID.mod, null, 'c-general', opts); // alias first
    assert(l.includes('timeout user 600000ms (mod: Spamming — again)'), l);
    l = await run('%a x! posted it twice', ID.mod, ID.gone, 'c-general', opts); // by reply, with a note
    assert(l.includes(`ban ${ID.gone} (mod: Serious NSFW content — posted it twice) purge 7200s`), l);
    done(await run('%a r', ID.mod, ID.user, 'c-general', opts), /Warned \*\*user\*\*.*: Be respectful$/);
  }],
  ['%a: usage lists aliases; non-mods and missing permissions are silently deleted', async () => {
    const opts = { actionAliases: 's = mute 10m Spamming\nx! = ban NSFW' };
    replied(await run(`%a ${ID.user} nope`, ID.mod, null, 'c-general', opts), /Aliases: `s`, `x!`/);
    replied(await run(`%a ${ID.user}`, ID.mod, null, 'c-general', {}), /none yet/);
    assert.deepEqual(await run(`%a ${ID.mod} s`, ID.user, null, 'c-general', opts), ['deleted']);
    replied(await run('%a s', ID.mod, null, 'c-general', opts), /Usage: `%a <user> <alias> \[note\]`/); // no target
    assert.deepEqual(parseActionAliases('a = mute Spamming\nb = yeet x\nc = kick\nd = mute 1h').errors, ['a = mute Spamming', 'b = yeet x']);
    assert.deepEqual(parseActionAliases('c = kick').aliases.get('c'), { action: 'k', dur: null, reason: 'No reason provided', steps: [], expires: null });
  }],
  ['long names: %warn, %kick, %ban, %action, %mute, %unban/%u', async () => {
    done(await run(`%WARN ${ID.user} long`), /Warned \*\*user\*\*.*: long$/);
    assert((await run(`%kick ${ID.user} long`)).includes('kick user (mod: long)'));
    assert((await run(`%ban ${ID.gone} long`)).includes(`ban ${ID.gone} (mod: long) purge 7200s`));
    assert((await run(`%action ${ID.user} s`, ID.mod, null, 'c-general', { actionAliases: 's = kick Spam' })).includes('kick user (mod: Spam)'));
    assert.deepEqual(await run(`%kick ${ID.mod}`, ID.user), ['deleted']); // same permission check
    for (const c of ['timeout', 'mute', 'm']) assert((await run(`%${c} ${ID.user} 10m long`)).includes('timeout user 600000ms (mod: long)'), c);
    for (const c of ['unban']) assert((await run(`%${c} ${ID.gone} long`)).includes(`unban ${ID.gone} (mod: long)`), c);
  }],
  ['%p: last N here, only a user\'s (mention or reply), result auto-posted', async () => {
    const p = (c, replyTo, opts) => run(c, ID.mod, replyTo, 'c1', opts);
    assert.deepEqual(await p('%p 2'), ['purge m3,m1', 'deleted', 'send: 🧹 Deleted 2 message(s) in <#c1>.']);
    assert.deepEqual((await p(`%purge 5 <@${ID.user}>`))[0], 'purge m1,m2');
    assert.deepEqual((await p('%p 1', ID.user))[0], 'purge m1');
    for (const [c, re] of [['%p', /Usage/], ['%p 0', /Usage/], ['%p 1001', /Usage/], ['%p 5 nope', /don't understand `nope`/], ['%p 5 <#500000000000000009>', /can't find that channel/]]) replied(await p(c), re);
    assert.deepEqual(await run('%p 5', ID.user, null, 'c1'), ['deleted']); // no Manage Messages: silently deleted
  }],
  ['%p: #channel and all (only channels normal members can see)', async () => {
    assert.deepEqual((await run('%p 1 <#500000000000000005>', ID.mod, null, 'c1'))[0], 'purge c5 m3');
    let l = await run('%p 1 all', ID.mod, null, 'c1');
    assert.deepEqual(l, ['purge m3', 'deleted', 'send: 🧹 Deleted 1 message(s) in <#c1>.']); // #members hidden from @everyone, #secret too
    l = await run('%p 1 all', ID.mod, null, 'c1', { purgeRole: 'r-member' });
    assert.deepEqual(l, ['purge m3', 'purge c5 m3', 'deleted', 'send: 🧹 Deleted 2 message(s) in 2 channels.']); // r-member is denied #secret
  }],
  ['%p!: Administrator only (Manage Messages is not enough)', async () => {
    assert.deepEqual(await run('%p!', ID.mod, null, 'c1'), ['deleted']);
    assert.deepEqual(await run('%purge! all confirm', ID.mod, null, 'c1'), ['deleted']);
  }],
  ['%p!: wipes everything; all needs confirm', async () => {
    members[ID.mod].permissions.add(P.Administrator);
    try {
    assert.deepEqual(await run('%p!', ID.mod, null, 'c1'), ['purge m3,m1,m2', 'deleted', 'send: 🧹 Deleted 3 message(s) in <#c1>.']);
    assert.deepEqual((await run(`%p! <@${ID.user}> <#500000000000000005>`, ID.mod, null, 'c1'))[0], 'purge c5 m1,m2');
    replied(await run('%p! all', ID.mod, null, 'c1'), /EVERY message in 1 channel\(s\)\. Run `%p! all confirm`/);
    assert.deepEqual((await run('%p! all confirm', ID.mod, null, 'c1')).at(-1), 'send: 🧹 Deleted 3 message(s) in <#c1>.');
    const ow = guild.channels.get('c1').permissionOverwrites;
    guild.channels.get('c1').permissionOverwrites = ows([{ id: guild.id, type: 0, allow: String(P.ViewChannel), deny: String(P.SendMessages) }]); // read-only: kept
    try { replied(await run('%p! all confirm', ID.mod, null, 'c1'), /No channels match/); } finally { guild.channels.get('c1').permissionOverwrites = ow; }
    } finally { members[ID.mod].permissions.delete(P.Administrator); }
  }],
  ['alias shorthand: %as, %bx!, %ms, %ks by reply; real commands and custom commands win', async () => {
    const opts = { actionAliases: 's = mute 1h Spamming\nx! = ban NSFW\nules = warn Read the rules' };
    assert((await run(`%as ${ID.user}`, ID.mod, null, 'c-general', opts)).includes('timeout user 3600000ms (mod: Spamming)'));
    assert((await run(`%AS ${ID.user} again`, ID.mod, null, 'c-general', opts)).includes('timeout user 3600000ms (mod: Spamming — again)'));
    assert((await run(`%bx! ${ID.gone}`, ID.mod, null, 'c-general', opts)).includes(`ban ${ID.gone} (mod: NSFW) purge 7200s`));
    assert((await run(`%ms ${ID.user}`, ID.mod, null, 'c-general', opts)).includes('timeout user 3600000ms (mod: Spamming)'));
    assert((await run(`%as${ID.user}`, ID.mod, null, 'c-general', opts)).includes('timeout user 3600000ms (mod: Spamming)')); // user glued on
    assert((await run(`%as<@${ID.user}> again`, ID.mod, null, 'c-general', opts)).includes('timeout user 3600000ms (mod: Spamming — again)'));
    assert((await run(`%bx!${ID.gone}`, ID.mod, null, 'c-general', opts)).includes(`ban ${ID.gone} (mod: NSFW) purge 7200s`));
    assert.deepEqual(await run(`%asx${ID.user}`, ID.mod, null, 'c-general', opts), []); // not an alias + user
    // Several users: once per user, in every form.
    const both = (l, re) => assert.equal(l.filter((x) => re.test(x)).length, 2, JSON.stringify(l, null, 1));
    for (const c of [`%a ${ID.user} ${ID.repeat} s`, `%a s ${ID.user} <@${ID.repeat}>`, `%as ${ID.user} ${ID.repeat}`, `%as${ID.user} ${ID.repeat} note`])
      both(await run(c, ID.mod, null, 'c-general', opts), /^timeout (user|repeat) 3600000ms \(mod: Spamming/);
    both(await run(`%k ${ID.user} ${ID.repeat} bye`, ID.mod, null, 'c-general', opts), /^kick (user|repeat) \(mod: bye\)$/);
    let l = await run(`%k ${ID.user} ${ID.admin} bye`, ID.mod, null, 'c-general', opts); // one fails: the other still goes ahead
    assert(l.includes('kick user (mod: bye)'), l);
    assert(l.includes(`send: \`${ID.admin}\`: ❌ That user is equal to or above you.`), l);
    assert.equal(l.filter((x) => x.startsWith('timeout') || x.startsWith('kick')).length, 1);
    assert((await run('%ks', ID.mod, ID.user, 'c-general', opts)).includes('kick user (mod: Spamming)')); // by reply
    assert.deepEqual(await run('%rules', ID.user, null, 'c-general', opts), ['send: Be nice.']); // custom command, not %r + ules
    assert.deepEqual(await run('%zs', ID.user, null, 'c-general', opts), []); // not a command letter
    assert.deepEqual(await run(`%ks ${ID.mod}`, ID.user, null, 'c-general', opts), ['deleted']); // same permission check
  }],
  ['automod: Discord keyword semantics, allow list, regex, mention spam', async () => {
    const kw = (keywords, content, extra = {}) => automod.matchRule({ type: 'keyword', keywords, regex: [], allow: [], ...extra }, content);
    assert.equal(kw(['cat'], 'a CAT sat'), 'CAT');
    assert.equal(kw(['cat'], 'catch it'), null); // whole word only
    assert.equal(kw(['cat*'], 'Catapult'), 'Cat');
    assert.equal(kw(['cat*'], 'bobcat'), null);
    assert.equal(kw(['*cat'], 'bobcat!'), null); // suffix must end the word
    assert.equal(kw(['*cat'], 'a bobcat'), 'cat');
    assert.equal(kw(['*cat*'], 'eduCation'), 'Cat');
    assert.equal(kw(['bad word'], 'such a bad word here'), 'bad word'); // phrases
    assert.equal(kw(['a.b'], 'axb'), null); // keywords are literal
    assert.equal(kw(['*cat*'], 'education'), 'cat');
    assert.equal(kw(['*cat*'], 'education', { allow: ['education'] }), null);
    assert.equal(kw(['*cat*'], 'education and a cat', { allow: ['education'] }), 'cat'); // other matches still count
    assert.equal(kw([], 'buy n1tro now', { regex: ['n[i1]tro'] }), 'n1tro');
    { // name rules also undo leet, i/l and u/v swaps, stretched and spaced-out letters; message rules don't
      const nm = (text, type = 'member_name') => automod.matchRule({ type, keywords: ['*epstein*', 'coomer'], regex: ['(?<![a-z])nazi(?![a-z])'], allow: ['*epsteinbarr*'] }, text);
      for (const s of ['Jeffrey Epsteln', '3pst31n', 'EPSTEIIIN', 'e p s t e i n', 'e.p.s.t.e.i.n', 'eps*tein', 'Epste!n', 'Єpst3ln', 'cooooomer', 'c00mer', 'Naz1', 'n a z i']) assert.match(nm(s) ?? '', / \(disguised\)$/, s);
      assert.equal(automod.matchRule({ type: 'member_name', keywords: [], regex: ['cock(?!atoo)'], allow: [] }, 'MorrayCockatoo'), null); // the bot's own nicknames
      for (const s of ['Comer', 'Eps Tein', 'crystal_ink', 'Bob1988', 'Epste1nBarr', 'J R Smith']) assert.equal(nm(s), null, s);
      assert.equal(nm('Jeffrey Epsteln', 'keyword'), null);
    }
    // character bypasses: other alphabets, fullwidth, maths letters, small caps, accents/zalgo, invisible characters, emoji letters
    for (const s of ['pоrn', 'ｐｏｒｎ', '𝐩𝐨𝐫𝐧', 'ᴘᴏʀɴ', 'p̷o̷r̷n̷', 'po​rn', '🅿🅾🆁🅽', 'ΡΟRΝ']) assert.equal(kw(['porn'], s), 'porn (disguised)', s);
    assert.equal(kw([], 'nіggеr', { regex: ['(?<![a-z])n+[i1]+g{2,}'] }), 'nigg (disguised)');
    assert.equal(kw(['badword'], 'badwєrd'.replace('є', 'o').replace('a', 'а')) && kw(['help'], 'hєlp'), 'help (disguised)'); // Cyrillic є
    assert.equal(kw(['*cat*'], 'еduсation', { allow: ['education'] }), null); // allow list still applies
    assert.equal(kw(['porn', 'cat'], 'Привет γειά café'), null); // ordinary other-alphabet text
    const ms = { type: 'mention_spam', mentionLimit: 2 };
    assert.equal(automod.matchRule(ms, '<@1> <@!1> <@&2>'), null); // 2 unique
    assert.equal(automod.matchRule(ms, '<@1> <@2> <@&3>'), '3 mentions (limit 2)');
    const bad = (f) => automod.parseRule({ name: 'x', block: 'on', ...f }, 'id').error;
    assert.match(bad({ type: 'keyword' }), /at least one word or pattern/);
    assert.match(bad({ keywords: 'x'.repeat(61) }), /60 characters/);
    assert.match(bad({ regex: '(' }), /Bad regex/);
    assert.match(bad({ type: 'mention_spam', mentionLimit: '51' }), /1-50/);
    assert.match(bad({ keywords: 'x', timeout: '5w' }), /4 weeks/);
    assert.match(automod.parseRule({ name: 'x', keywords: 'x' }, 'id').error, /at least one thing to happen/);
    assert.deepEqual(automod.parseRule({ name: 'n', keywords: 'a, b\nc', enabled: 'on', block: 'on', exemptRoles: '300000000000000001 junk' }, 'id').rule.keywords, ['a', 'b', 'c']);
  }],
  ['automod: blocks, DMs, times out, alerts; exemptions; blocked commands do not run', async () => {
    const rule = (over) => automod.parseRule({ name: 'Slurs', enabled: 'on', keywords: 'badword', block: 'on', blockMessage: 'no slurs', alertChannel: '600000000000000001', timeout: '10m', ...over }, 'r1').rule;
    automod.saveRules(guild.id, [rule()]);
    try {
      let l = await run('you badword', ID.user, null, 'c1');
      assert.deepEqual(l.slice(0, 3), ['deleted', 'dm user: 🛡️ Your message in **Test Server** was blocked by AutoMod: no slurs', 'timeout user 600000ms (AutoMod: Slurs)']);
      assert.match(l[3], /^send to 600000000000000001: 🛡️ AutoMod \*\*Slurs\*\* flagged <@100000000000000003> in <#c1> \(blocked the message, timed out for 10m\)\.\nMatched: `badword`\n> you badword$/);
      assert.equal(l.length, 4);
      assert.deepEqual(await run('fine message', ID.user, null, 'c1'), []);
      l = await run(`%k ${ID.user} badword`, ID.mod, null, 'c1'); // a mod's command with a keyword: blocked, so no kick
      assert(!l.some((x) => x.startsWith('kick')), l);
      assert.equal(l[0], 'deleted');
      automod.saveRules(guild.id, [rule({ exemptChannels: '600000000000000002', exemptRoles: '300000000000000001' })]);
      assert.deepEqual(await run('badword', ID.user, null, '600000000000000002'), []); // exempt channel
      assert.equal((await run('badword', ID.user, null, 'c1'))[0], 'deleted'); // other channels still checked
      automod.saveRules(guild.id, [rule({ exemptChannels: '600000000000000099' })]);
      guild.channels.get('c1').parentId = '600000000000000099';
      try { assert.deepEqual(await run('badword', ID.user, null, 'c1'), []); } finally { delete guild.channels.get('c1').parentId; } // exempt category
      assert.equal((await run('badword', ID.user, null, 'c1'))[0], 'deleted');
      automod.saveRules(guild.id, [rule({ exemptChannels: '600000000000000002', exemptRoles: '300000000000000001' })]);
      const roles = members[ID.user].roles;
      members[ID.user].roles = { ...roles, roleIds: ['300000000000000001'] };
      try { assert.deepEqual(await run('badword', ID.user, null, 'c1'), []); } finally { members[ID.user].roles = roles; } // exempt role
      members[ID.user].permissions.add(P.ManageGuild);
      automod.saveRules(guild.id, [rule()]);
      assert.deepEqual(await run('badword', ID.user, null, 'c1'), []); // Manage Server is exempt
      members[ID.user].permissions.delete(P.ManageGuild);
      automod.saveRules(guild.id, [{ ...rule({ block: '', timeout: '' }), enabled: true }]); // alert only: message stays
      l = await run('badword', ID.user, null, 'c1');
      assert.equal(l.length, 1);
      assert.match(l[0], /^send to 600000000000000001: .*flagged <@100000000000000003> in <#c1>\.\n/);
      automod.saveRules(guild.id, [{ ...rule(), enabled: false }]);
      assert.deepEqual(await run('badword', ID.user, null, 'c1'), []);
      automod.saveRules(guild.id, []);
      automod.saveRules('200000000000000002', [rule()]); // another community's rule
      assert.deepEqual(await run('badword', ID.user, null, 'c1'), []);
      assert.equal(automod.loadRules('200000000000000002').length, 1);
    } finally { automod.saveRules(guild.id, []); automod.saveRules('200000000000000002', []); }
  }],
  ['automod: attachment rule deletes a file-only message with a blocked type; keyword rules ignore it', async () => {
    const files = (name) => ({ attachments: new Map([['a1', { filename: name, url: null }]]) });
    automod.saveRules(guild.id, [automod.parseRule({ name: 'Files', enabled: 'on', type: 'attachment', blockTypes: 'exe', block: 'on', alertChannel: '600000000000000001' }, 'f1').rule,
      automod.parseRule({ name: 'Slurs', enabled: 'on', keywords: 'badword', block: 'on' }, 'k1').rule]);
    try {
      const l = await run('', ID.user, null, 'c1', undefined, files('free.exe'));
      assert.equal(l[0], 'deleted', l);
      assert.match(l.at(-1), /AutoMod \*\*Files\*\* flagged .*\nMatched: `free\.exe \(blocked file type\)`\n> free\.exe$/);
      assert.deepEqual(await run('', ID.user, null, 'c1', undefined, files('cat.png')), []);
    } finally { automod.saveRules(guild.id, []); }
  }],
  ['automod: Fluxer links to this server are allowed (toggle), other servers\' still checked', async () => {
    automod.saveRules(guild.id, [automod.parseRule({ name: 'Links', enabled: 'on', regex: '(?:https?://|fluxer\\.gg/)\\S+', block: 'on' }, 'r9').rule]);
    const invites = { ours: guild.id, theirs: '200000000000000009' };
    guild.fetchInvite = async (code) => (code in invites ? { guildSnapshot: { id: invites[code] } } : Promise.reject(Object.assign(new Error('Unknown invite'), { statusCode: 404 })));
    try {
      for (const s of [`https://fluxer.app/channels/${guild.id}/600000000000000001`, `see web.fluxer.app/channels/${guild.id}/600000000000000001/600000000000000002 ok`, 'fluxer.gg/ours', 'https://fluxer.app/invite/ours', `https://fluxer.com/channels/${guild.id}/600000000000000001/600000000000000002`, 'fluxer.com/invite/ours'])
        assert.deepEqual(await run(s, ID.user, null, 'c1'), [], s);
      for (const s of ['https://fluxer.app/channels/200000000000000009/600000000000000001', 'fluxer.gg/theirs', 'fluxer.gg/gone', `fluxer.gg/ours https://evil.example`])
        assert.equal((await run(s, ID.user, null, 'c1'))[0], 'deleted', s);
      assert.equal((await run('fluxer.gg/ours', ID.user, null, 'c1', { ownLinks: false }))[0], 'deleted'); // toggled off
    } finally { automod.saveRules(guild.id, []); delete guild.fetchInvite; }
  }],
  ['automod: warn (with automatic actions), kick, ban', async () => {
    const rule = (over) => automod.parseRule({ name: 'Scam', enabled: 'on', keywords: 'scamlink', block: 'on', ...over }, 'r2').rule;
    const warnsOf = (id) => JSON.parse(readFileSync(process.env.ONYX_WARN_FILE, 'utf8'))[`${guild.id}:${id}`] ?? [];
    assert.equal(automod.parseRule({ name: 'x', keywords: 'x', ban: 'on' }, 'id').rule.ban, true); // ban alone is an action
    try {
      automod.saveRules(guild.id, [rule({ warn: 'on', kick: 'on', blockMessage: 'no scams' })]);
      const before = warnsOf(ID.repeat).length;
      let l = await run('scamlink', ID.repeat, null, 'c1');
      assert(l.includes('dm repeat: ⚠️ You were warned in **Test Server**: no scams'), l);
      assert(l.includes('kick repeat (AutoMod: Scam)'), l);
      assert.deepEqual(warnsOf(ID.repeat).at(-1).by, ID.bot);
      assert.equal(warnsOf(ID.repeat).length, before + 1);
      automod.saveRules(guild.id, [rule({ kick: 'on', ban: 'on' })]); // ban wins
      l = await run('scamlink', ID.repeat, null, 'c1');
      assert(l.includes('ban 100000000000000006 (AutoMod: Scam) purge 7200s'), l);
      assert(!l.some((x) => x.startsWith('kick')), l);
      // The warning reaches an automatic ban: no second ban/kick from the rule.
      automod.saveRules(guild.id, [rule({ warn: 'on', kick: 'on' })]);
      const n = warnsOf(ID.repeat).length + 1;
      l = await run('scamlink', ID.repeat, null, 'c1', { autoActions: `${n} ban` });
      assert.equal(l.filter((x) => x.startsWith('ban') || x.startsWith('kick')).length, 1, l);
      assert(l.some((x) => x.startsWith('ban')), l);
    } finally { automod.saveRules(guild.id, []); }
  }],
  ['automod: runs an alias, with escalation; unknown alias is reported', async () => {
    const opts = { actionAliases: 'am = timeout 1h Automod spam; ban; expires 1d' };
    const rule = (over) => automod.parseRule({ name: 'Spam', enabled: 'on', keywords: 'spamword', alertChannel: '600000000000000001', alias: 'AM', ...over }, 'r3').rule;
    assert.equal(rule().alias, 'am');
    assert.match(automod.parseRule({ name: 'x', keywords: 'x', alias: 'a b' }, 'id').error, /an alias name/);
    assert.equal(automod.parseRule({ name: 'x', keywords: 'x', alias: 'am' }, 'id').rule.alias, 'am'); // alias alone is an action
    try {
      automod.saveRules(guild.id, [rule()]);
      let l = await run('spamword', ID.admin, null, 'c1', opts); // a fresh user: 1st violation
      assert(l.includes('timeout admin 3600000ms (AutoMod: Spam)'), l);
      assert(l.includes('dm admin: 🔇 You were timed out in **Test Server** for 1h: Automod spam (violation #1)'), l);
      assert.match(l.at(-1), /\(alias am: timed out for 1h\)/);
      l = await run('spamword', ID.admin, null, 'c1', opts); // 2nd: ban
      assert(l.includes('ban 100000000000000004 (AutoMod: Spam) purge 7200s'), l);
      assert.match(l.at(-1), /\(alias am: banned\)/);
      l = await run('spamword', ID.admin, null, 'c1', {}); // alias removed from Settings
      assert.match(l.at(-1), /alias `am` not found/);
      // Alias syntax in the rule itself, counted per rule.
      assert.match(automod.parseRule({ name: 'x', keywords: 'x', alias: 'kick; bogus' }, 'id').error, /Bad alias action/);
      assert.equal(automod.parseRule({ name: 'x', keywords: 'x', alias: 'kick Ads; ban;' }, 'id').rule.alias, 'kick Ads; ban;'); // case kept
      automod.saveRules(guild.id, [rule({ alias: 'kick Unsolicited advertising; ban;' })]);
      l = await run('spamword', ID.mod2, null, 'c1', opts);
      assert(l.includes('dm mod2: 👢 You were kicked from **Test Server** by AutoMod: Unsolicited advertising (violation #1)'), l);
      assert.match(l.at(-1), /\(action: kicked\)/);
      l = await run('spamword', ID.mod2, null, 'c1', opts);
      assert.match(l.at(-1), /\(action: banned\)/);
      // 2 in 30 minutes = kick; after that the record is kept, so the next one (after a rejoin) = ban.
      automod.saveRules(guild.id, [rule({ alias: 'warn Do not send invites; kick; ban; expires 30m' })]);
      const vf = process.env.ONYX_VIOLATION_FILE;
      const age = (min) => { // move every stored violation `min` minutes into the past
        const v = JSON.parse(readFileSync(vf, 'utf8'));
        const back = (t) => new Date(Date.parse(t) - min * 60e3).toISOString();
        for (const k in v) v[k] = v[k].map((e) => (typeof e === 'string' ? back(e) : { ...e, at: back(e.at) }));
        writeFileSync(vf, JSON.stringify(v));
      };
      const inv = async () => (await run('spamword', ID.inv, null, 'c1', opts)).at(-1);
      assert.match(await inv(), /\(action: warned/);
      age(31);
      assert.match(await inv(), /\(action: warned/); // the first one expired: still the 1st
      assert.match(await inv(), /\(action: kicked\)/); // 2 within 30 minutes
      age(24 * 60);
      assert.match(await inv(), /\(action: banned\)/); // rejoined a day later: kick was kept
    } finally { automod.saveRules(guild.id, []); }
  }],
  ['%pause: toggles Send Messages for @everyone in this channel', async () => {
    const V = String(P.ViewChannel), S = String(P.SendMessages);
    assert.deepEqual(await run('%pause', ID.mod, null, 'c1'), [`ow ${guild.id} allow=${V} deny=${S}`, 'deleted', 'send: ⏸️ This channel is paused: only staff can send messages. Use the same command again to unpause.']);
    assert.deepEqual(JSON.parse(readFileSync(process.env.ONYX_PAUSE_FILE)), { c1: { guild: guild.id, was: null } });
    assert.deepEqual(await run('%PAUSE', ID.mod, null, 'c1'), [`ow ${guild.id} allow=${V} deny=0`, 'deleted', 'send: ▶️ This channel is unpaused.']);
    assert.deepEqual(JSON.parse(readFileSync(process.env.ONYX_PAUSE_FILE)), {});
    assert.deepEqual(await run('%pause', ID.user, null, 'c1'), ['deleted']); // needs Manage Channels
  }],
  ['%pause: restores the previous state (announcements stay locked; a created overwrite is removed)', async () => {
    const S = String(P.SendMessages);
    guild.channels.set('c6', { id: 'c6', name: 'news', isTextBased: () => true, permissionOverwrites: ows([{ id: guild.id, type: 0, allow: '0', deny: S }]) });
    guild.channels.set('c7', { id: 'c7', name: 'bare', isTextBased: () => true, permissionOverwrites: ows([]) });
    try {
      await run('%pause', ID.mod, null, 'c6');
      assert.equal((await run('%pause', ID.mod, null, 'c6'))[0], `ow ${guild.id} allow=0 deny=${S}`); // still denied
      assert.equal((await run('%pause', ID.mod, null, 'c7'))[0], `ow ${guild.id} allow=0 deny=${S}`);
      assert.equal((await run('%pause', ID.mod, null, 'c7'))[0], `ow ${guild.id} deleted`);
    } finally { guild.channels.delete('c6'); guild.channels.delete('c7'); }
  }],
  ['%pause! confirm: pauses every channel normal members see, then unpauses them all', async () => {
    replied(await run('%pause!', ID.mod, null, 'c1'), /pause! confirm/); // needs confirm
    assert.deepEqual(JSON.parse(readFileSync(process.env.ONYX_PAUSE_FILE)), {});
    let l = await run('%pause! confirm', ID.mod, null, 'c1', { purgeRole: 'r-member' }); // c1 + #members (not #secret)
    assert.equal(l.filter((x) => x.startsWith('ow')).length, 2, JSON.stringify(l));
    assert.equal(l.at(-1), 'send: ⏸️ Paused 2 channel(s). Run it again to unpause them all.');
    l = await run('%pause! confirm', ID.mod, null, 'c1');
    assert.equal(l.at(-1), 'send: ▶️ Unpaused 2 channel(s).');
    assert.deepEqual(JSON.parse(readFileSync(process.env.ONYX_PAUSE_FILE)), {});
  }],
  ['%pause!: leaves %pause-paused channels paused, and keeps a by-hand unpause', async () => {
    await run('%pause', ID.mod, null, 'c1');
    let l = await run('%pause! confirm', ID.mod, null, 'c1', { purgeRole: 'r-member' });
    assert.equal(l.at(-1), 'send: ⏸️ Paused 1 channel(s). Run it again to unpause them all.'); // c1 was already paused
    const [other] = Object.keys(JSON.parse(readFileSync(process.env.ONYX_PAUSE_FILE))).filter((id) => id !== 'c1');
    const ch = guild.channels.get(other), cur = ch.permissionOverwrites.toJSON().find((o) => o.id === guild.id);
    await ch.permissionOverwrites.edit(guild.id, { type: 0, allow: String(P.SendMessages), deny: '0' }); // a mod unlocks it by hand
    log.length = 0;
    l = await run('%pause! confirm', ID.mod, null, 'c1');
    assert.equal(l.filter((x) => x.startsWith('ow')).length, 0, JSON.stringify(l)); // by-hand change kept
    assert.deepEqual(Object.keys(JSON.parse(readFileSync(process.env.ONYX_PAUSE_FILE))), ['c1']);
    await ch.permissionOverwrites.edit(guild.id, { type: 0, allow: cur.allow, deny: String(BigInt(cur.deny) & ~P.SendMessages) });
    await run('%pause', ID.mod, null, 'c1');
    assert.deepEqual(JSON.parse(readFileSync(process.env.ONYX_PAUSE_FILE)), {});
  }],
  ['%u: undoes your last action, then the one before; kicks/purges cannot be undone', async () => {
    const m = (c, opts) => run(c, ID.mod2, null, 'c1', opts);
    const warnsOf = (id) => JSON.parse(readFileSync(process.env.ONYX_WARN_FILE))[`${guild.id}:${id}`] ?? [];
    replied(await m('%u'), /Nothing to undo/);
    const before = warnsOf(ID.user).length;
    await m(`%w ${ID.user} oops`);
    assert.equal(warnsOf(ID.user).length, before + 1);
    assert.deepEqual(await m('%undo'), ['deleted', 'send: ↩️ Removed the warning for **user**.']);
    assert.equal(warnsOf(ID.user).length, before);
    await m(`%m ${ID.user} 10m x`);
    await m(`%b ${ID.gone} x`);
    await m(`%ub ${ID.gone} x`);
    await m(`%k ${ID.user} x`);
    replied(await m('%u'), /kicking \*\*user\*\*\) can't be undone/);
    assert.deepEqual(await m('%u'), [`ban ${ID.gone} (mod2: undo) purge undefineds`, 'deleted', `send: ↩️ Banned **${ID.gone}** again.`]);
    assert.deepEqual(await m('%u'), [`unban ${ID.gone} (mod2: undo)`, 'deleted', `send: ↩️ Unbanned **${ID.gone}**.`]);
    assert.deepEqual(await m('%u'), ['timeout user nullms (mod2: undo)', 'deleted', 'send: ↩️ Lifted the timeout on **user**.']);
    replied(await m('%u'), /Nothing to undo/);
  }],
  ['%u <user> / %u<id>: undoes the newest action on that user by any mod, skipping kicks; history is on disk', async () => {
    const warnsOf = (id) => JSON.parse(readFileSync(process.env.ONYX_WARN_FILE))[`${guild.id}:${id}`] ?? [];
    await run(`%m ${ID.repeat} 10m x`, ID.mod, null, 'c1');
    const before = warnsOf(ID.repeat).length;
    await run(`%w ${ID.repeat} y`, ID.mod2, null, 'c1');
    await run(`%k ${ID.repeat} z`, ID.mod2, null, 'c1');
    await run(`%w ${ID.user} other`, ID.mod2, null, 'c1');
    assert(readFileSync(process.env.ONYX_UNDO_FILE, 'utf8').includes(ID.repeat)); // survives a restart
    assert.deepEqual(await run(`%u${ID.repeat}`, ID.mod, null, 'c1'), ['deleted', 'send: ↩️ Removed the warning for **repeat**.']); // mod2's warn
    assert.equal(warnsOf(ID.repeat).length, before);
    assert.deepEqual(await run(`%u <@${ID.repeat}>`, ID.mod2, null, 'c1'), ['timeout repeat nullms (mod2: undo)', 'deleted', 'send: ↩️ Lifted the timeout on **repeat**.']); // mod's timeout
    replied(await run("%u 100000000000000077", ID.mod, null, "c1"), /Nothing to undo for/);
    // Nothing recorded: lifts a current timeout or ban instead (given by hand, or before undo was saved).
    members[ID.inv].communicationDisabledUntil = new Date(Date.now() + 60e3);
    try { assert.deepEqual(await run(`%u${ID.inv}`, ID.mod, null, 'c1'), ['timeout inv nullms (mod: undo)', 'deleted', 'send: ↩️ Lifted the timeout on **inv**.']); }
    finally { delete members[ID.inv].communicationDisabledUntil; }
    guild.bans = ['100000000000000078'];
    try {
      assert.deepEqual(await run('%u 100000000000000078', ID.mod, null, 'c1'), ['unban 100000000000000078 (mod: undo)', 'deleted', 'send: ↩️ Unbanned **100000000000000078**.']);
    } finally { guild.bans = []; }
    assert.deepEqual(await run('%u', ID.mod2, null, 'c1'), ['deleted', 'send: ↩️ Removed the warning for **user**.']); // plain %u: own last, untouched
    replied(await run('%u', ID.mod2, null, 'c1'), /kicking \*\*repeat\*\*/);
    replied(await run('%u', ID.mod2, null, 'c1'), /Nothing to undo/);
  }],
  ['chains: ; and & always run, && only after success, || only after failure; reasons with & stay whole', async () => {
    let l = await run(`%w ${ID.inv} Tom & Jerry; %m ${ID.inv} 1m x`, ID.mod, null, 'c1');
    assert(l.some((x) => x.includes('Warned **inv**') && x.includes('Tom & Jerry')), l);
    assert(l.includes('timeout inv 60000ms (mod: x)'), l);
    l = await run(`%k ${ID.admin} x && %m ${ID.inv} 1m y`, ID.mod, null, 'c1'); // admin is above mod: fails
    assert(l.some((x) => x.startsWith(`send: \`%k ${ID.admin} x\`: ❌`)), l);
    assert(!l.some((x) => x.startsWith('timeout inv')), l);
    l = await run(`%k ${ID.admin} x || %m ${ID.inv} 1m y`, ID.mod, null, 'c1');
    assert(l.includes('timeout inv 60000ms (mod: y)'), l);
    l = await run(`%m ${ID.inv} 1m z || %k ${ID.inv} x`, ID.mod, null, 'c1');
    assert(!l.some((x) => x.startsWith('kick')), l);
    l = await run(`%k ${ID.inv} x && %rules`, ID.user, null, 'c1'); // no permission: silent, counts as failed
    assert(!l.includes('send: Be nice.'), l);
    l = await run(`%k ${ID.inv} x & %rules`, ID.user, null, 'c1');
    assert(l.includes('send: Be nice.'), l);
  }],
  ['edited commands: undone and redone, the reply is edited; a kick is left alone; repeated update events are ignored', async () => {
    const { handleNew, onEdit } = await import('./edits.js');
    const warnsOf = (id) => JSON.parse(readFileSync(process.env.ONYX_WARN_FILE))[`${guild.id}:${id}`] ?? [];
    let k = 0;
    const post = (t) => { const id = `r${++k}`; log.push(`post ${id}: ${t}`); return { id, edit: async (o) => log.push(`edit ${id}: ${o.content}`), delete: async () => log.push(`delete ${id}`) }; };
    const msg = (id, content) => ({
      id, content, guild, guildId: guild.id, channelId: 'c1', author: { id: ID.mod, username: 'mod', bot: false }, member: members[ID.mod], editedAt: null,
      client: { user: { id: ID.bot }, channels: { send: async () => {} } },
      reply: async (t) => post(`reply ${t}`), send: async (t) => post(t), delete: async () => log.push('deleted'),
    });
    const edit = async (m, content, at) => { log = []; m.content = content; m.editedAt = new Date(at); await onEdit({}, null, m, { [guild.id]: {} }); return log; };
    log = [];
    const m = msg('900000000000000101', `%k ${ID.admin} x`);
    await handleNew(m, '%', {});
    assert.match(log.at(-1), /^post r1: reply ❌/);
    const before = warnsOf(ID.inv).length;
    let l = await edit(m, `%w ${ID.inv} fixed`, 1);
    assert(l.some((x) => /^edit r1: ⚠️ Warned \*\*inv\*\*/.test(x)), JSON.stringify(l)); // the error reply now says what happened
    assert.equal(warnsOf(ID.inv).length, before + 1);
    assert.deepEqual(await edit(m, `%w ${ID.inv} fixed`, 1), []); // same edit again (e.g. a link preview): nothing
    l = await edit(m, `%n ${ID.inv} just a note`, 2);
    assert.equal(warnsOf(ID.inv).length, before, 'the warning was undone');
    assert(l.includes('delete r1'), JSON.stringify(l)); // a note is silent: the old reply goes
    assert(JSON.parse(readFileSync(process.env.ONYX_NOTE_FILE, 'utf8'))[`${guild.id}:${ID.inv}`].some((n) => n.text === 'just a note'));
    await edit(m, 'never mind', 3); // no command any more: the note is undone
    assert(!JSON.parse(readFileSync(process.env.ONYX_NOTE_FILE, 'utf8'))[`${guild.id}:${ID.inv}`]?.some((n) => n.text === 'just a note'));
    const kick = msg('900000000000000102', `%k ${ID.inv} bye`);
    log = []; await handleNew(kick, '%', {});
    assert(log.includes('kick inv (mod: bye)'), JSON.stringify(log));
    assert.deepEqual(await edit(kick, `%k ${ID.user} oops`, 4), []); // a kick can't be undone, so the edit isn't acted on
  }],
  ['-s / --silent: the action happens, nothing is posted, replied or DMed; chains still see success', async () => {
    let l = await run(`%m ${ID.inv} 1m spam -s`, ID.mod, null, 'c1');
    assert.deepEqual(l, ['timeout inv 60000ms (mod: spam)', 'deleted']);
    l = await run(`%w --SILENT ${ID.inv} quiet`, ID.mod, null, 'c1');
    assert.deepEqual(l, ['deleted']);
    assert.equal(JSON.parse(readFileSync(process.env.ONYX_WARN_FILE))[`${guild.id}:${ID.inv}`].at(-1).reason, 'quiet');
    assert.deepEqual(await run(`%k ${ID.admin} -s`, ID.mod, null, 'c1'), []); // the error is silent too
    l = await run(`%m ${ID.inv} 1m a -s && %rules`, ID.mod, null, 'c1');
    assert(l.includes('send: Be nice.'), JSON.stringify(l));
    await run(`%u ${ID.inv} -s`, ID.mod, null, 'c1'); await run(`%u ${ID.inv} -s`, ID.mod, null, 'c1'); await run(`%u ${ID.inv} -s`, ID.mod, null, 'c1');
  }],
  ['%u: a warn\'s automatic timeout is undone too; pause is undone; others can\'t use it', async () => {
    const m = (c, opts) => run(c, ID.mod2, null, 'c1', opts);
    let l = await m(`%w ${ID.norole} spam`, { autoActions: '1 mute 10m' });
    assert(l.includes('timeout norole 600000ms (Automatic: 1 warnings)'), l);
    assert.deepEqual(await m('%u'), ['timeout norole nullms (mod2: undo)', 'deleted', 'send: ↩️ Removed the warning for **norole** and lifted the automatic timeout.']);
    await m('%pause');
    l = await m('%u');
    assert.equal(l.at(-1), 'send: ↩️ ▶️ This channel is unpaused.');
    assert.deepEqual(JSON.parse(readFileSync(process.env.ONYX_PAUSE_FILE)), {});
    await m('%pause'); await run('%pause', ID.mod, null, 'c1'); // someone else unpaused it since
    replied(await m('%u'), /already changed/);
    assert.deepEqual(await run('%u', ID.user, null, 'c1'), ['deleted']); // needs Moderate Members
  }],
  ['aliases page rows: name + script -> lines; empty rows skipped; bad rows rejected', async () => {
    const { aliasesFromRows: rows } = await import('./bot.js');
    assert.deepEqual(rows(['s', '', 'R'], ['timeout 10m Spam, eggs; ban', '', 'warn Be nice']), { text: 's = timeout 10m Spam, eggs; ban\nR = warn Be nice' });
    assert.match(rows(['a b'], ['warn x']).error, /Row 1: .*no spaces/);
    assert.match(rows(['a=b'], ['warn x']).error, /no spaces or "="/);
    assert.match(rows(['', 'x'], ['', '']).error, /Row 2 \(x\): the actions are empty/);
    assert.match(rows(['s', 'S'], ['warn a', 'warn b']).error, /listed twice/);
    assert.equal(parseActionAliases(rows(['s'], ['timeout 10m Spam, eggs; ban']).text).aliases.get('s').reason, 'Spam, eggs');
  }],
  ['alias escalation: parses steps and expiry, rejects bad parts', async () => {
    const a = parseActionAliases('h! = timeout 12h Hate speech; timeout 1h ;BAN; expires 30d;').aliases.get('h!');
    assert.equal(a.reason, 'Hate speech');
    assert.deepEqual(a.steps, [{ count: 2, action: 't', dur: '1h' }, { count: 3, action: 'b', dur: null }]);
    assert.equal(a.expires, 30 * 86400e3);
    assert.deepEqual(parseActionAliases('s = warn x').aliases.get('s').steps, []);
    assert.deepEqual(parseActionAliases('a = warn x; timeout\nb = warn x; 2 = ban\nc = warn x; kick 1h\nd = warn x; expires soon\ne = warn x; nonsense').errors.length, 5);
  }],
  ['alias escalation: Nth violation per user, stays at the last step, counts reason use, undo forgets it', async () => {
    const opts = { actionAliases: 'z = warn Spamming; mute 1h; kick' };
    const m = (c) => run(c, ID.mod2, null, 'c1', opts);
    let l = await m(`%a ${ID.repeat} z`);
    done(l, /Warned \*\*repeat\*\*.*: Spamming \(violation #1\)/);
    l = await m(`%az ${ID.repeat}`);
    assert(l.includes('timeout repeat 3600000ms (mod2: Spamming (violation #2))'), JSON.stringify(l));
    assert.deepEqual(await m('%u'), ['timeout repeat nullms (mod2: undo)', 'deleted', 'send: ↩️ Lifted the timeout on **repeat**.']);
    l = await m(`%az ${ID.repeat}`); // undone, so #2 again
    assert(l.includes('timeout repeat 3600000ms (mod2: Spamming (violation #2))'), JSON.stringify(l));
    l = await m(`%w ${ID.repeat} z`); // as a reason: counts, but stays a warn
    done(l, /Warned.*: Spamming \(violation #3\)/);
    l = await m(`%az ${ID.repeat}`);
    assert(l.includes('kick repeat (mod2: Spamming (violation #4))'), JSON.stringify(l)); // past the last step: the last step
    l = await m(`%az ${ID.user}`); // per user
    done(l, /Warned \*\*user\*\*.*\(violation #1\)/);
    members[ID.repeat].kickable = false; // a failed action doesn't count
    try { replied(await m(`%az ${ID.repeat}`), /can't do that/); } finally { members[ID.repeat].kickable = true; }
    assert((await m(`%az ${ID.repeat}`)).includes('kick repeat (mod2: Spamming (violation #5))'));
  }],
  ['%rn / rename action: {rand} {display} {user}, quoted name + reason DMs, needs Manage Nicknames, undo, aliases, AutoMod', async () => {
    const u = members[ID.user], perms = members[ID.mod].permissions;
    assert.deepEqual(await run(`%rn ${ID.user} x`), ['deleted']); // no Manage Nicknames
    perms.add(P.ManageNicknames);
    u.user.globalName = 'Uzi';
    try {
      let l = await run(`%rn ${ID.user} {display} ({user}) muted`);
      assert.equal(l[0], 'nick user Uzi (user) muted', l);
      done(l, /Renamed \*\*user\*\* to \*\*Uzi \(user\) muted\*\*/);
      assert(!l.some((x) => x.startsWith('dm')), l); // no reason: no DM
      l = await run('%rename "{rand}" Bad name', ID.mod, ID.user);
      assert.match(l[0], /^nick user [A-Z][a-z]+[A-Z][a-z]+$/, l);
      assert(l.some((x) => /^dm user: ✏️ Your nickname in \*\*Test Server\*\* was changed to \*\*[A-Za-z]+\*\*: Bad name$/.test(x)), l);
      assert.deepEqual(await run('%u'), ['nick user Uzi (user) muted', 'deleted', 'send: ↩️ Renamed **user** back to **Uzi (user) muted**.']);
      assert.deepEqual(await run(`%ren ${ID.user}`), ['nick user null', 'send: ✏️ Removed the nickname of **user**.', 'deleted']);
      // As actions: quoted first name then a reason; a later step's whole text is the name.
      const p = parseActionAliases('n = rename "{user} (rn)" Bad name; rename {display} the 2nd; rename ""\nbad = rename\nbad2 = warn x; rename "a" b');
      assert.deepEqual(p.errors, ['bad = rename', 'bad2 = warn x; rename "a" b']);
      const a = p.aliases.get('n');
      assert.equal(a.nick, '{user} (rn)'); assert.equal(a.reason, 'Bad name');
      assert.deepEqual(a.steps, [{ count: 2, action: 'rn', dur: null, nick: '{display} the 2nd' }, { count: 3, action: 'rn', dur: null, nick: '' }]);
      const opts = { actionAliases: 'n = rename "{user} (rn)" Bad name; rename {display} the 2nd' };
      l = await run(`%an ${ID.user}`, ID.mod, null, 'c1', opts);
      assert.equal(l[0], 'nick user user (rn)', l);
      assert(l.includes('dm user: ✏️ Your nickname in **Test Server** was changed to **user (rn)**: Bad name (violation #1)'), l);
      assert.equal((await run(`%an ${ID.user}`, ID.mod, null, 'c1', opts))[0], 'nick user Uzi the 2nd');
      // AutoMod: the rule's own actions.
      automod.saveRules(guild.id, [automod.parseRule({ name: 'Nm', enabled: 'on', keywords: 'renameme', alertChannel: '600000000000000001', alias: 'rename {rand} Rude' }, 'r9').rule]);
      l = await run('renameme', ID.user, null, 'c1');
      assert.match(l[0], /^nick user [A-Z][a-z]+[A-Z][a-z]+$/, l);
      assert.match(l.at(-1), /\(action: renamed to [A-Za-z]+\)/);
    } finally { perms.delete(P.ManageNicknames); delete u.user.globalName; u.nick = undefined; automod.saveRules(guild.id, []); }
  }],
  ['alias escalation: expired violations stop counting', async () => {
    const opts = { actionAliases: 'y = warn Rude; kick; expires 1h' };
    writeFileSync(process.env.ONYX_VIOLATION_FILE, JSON.stringify({ [`${guild.id}:${ID.repeat}:y`]: [new Date(Date.now() - 2 * 3600e3).toISOString()] }));
    done(await run(`%ay ${ID.repeat}`, ID.mod2, null, 'c1', opts), /Warned.*\(violation #1\)/);
    assert.equal(JSON.parse(readFileSync(process.env.ONYX_VIOLATION_FILE))[`${guild.id}:${ID.repeat}:y`].length, 1); // old one pruned
    assert((await run(`%ay ${ID.repeat}`, ID.mod2, null, 'c1', opts)).includes('kick repeat (mod2: Rude (violation #2))'));
  }],
  ['%n / %note: silent private note, no DM; undo removes it; not a warning', async () => {
    const warnsBefore = JSON.stringify(JSON.parse(readFileSync(process.env.ONYX_WARN_FILE)));
    assert.deepEqual(await run(`%n ${ID.user} seems like an alt`, ID.mod2, null, 'c1'), ['deleted']);
    assert.deepEqual(await run(`%note ${ID.gone} left after raid`, ID.mod2, null, 'c1'), ['deleted']); // users who left too
    assert.deepEqual(await run('%n watch this', ID.mod2, ID.user, 'c1', { actionAliases: 'watch = ban x' }), ['deleted']); // by reply; no alias expansion
    const notes = JSON.parse(readFileSync(process.env.ONYX_NOTE_FILE));
    assert.deepEqual(notes[`${guild.id}:${ID.user}`].map((n) => n.text), ['seems like an alt', 'watch this']);
    assert.equal(JSON.stringify(JSON.parse(readFileSync(process.env.ONYX_WARN_FILE))), warnsBefore);
    assert.deepEqual(await run('%u', ID.mod2, null, 'c1'), ['deleted', 'send: ↩️ Removed the note on **user**.']);
    assert.equal(JSON.parse(readFileSync(process.env.ONYX_NOTE_FILE))[`${guild.id}:${ID.user}`].length, 1);
    replied(await run(`%n ${ID.user}`, ID.mod2, null, 'c1'), /Usage: `%n <user> <note>`/);
    assert.deepEqual(await run(`%n ${ID.mod} x`, ID.user, null, 'c1'), ['deleted']); // needs Moderate Members
  }],
  ['%dw / %dn: delete one warning or note by number, or all; glued', async () => {
    const W = () => JSON.parse(readFileSync(process.env.ONYX_WARN_FILE));
    const N = () => JSON.parse(readFileSync(process.env.ONYX_NOTE_FILE));
    const k = (id) => `${guild.id}:${id}`;
    for (const r of ['one', 'two', 'three']) await run(`%w ${ID.inv} ${r}`, ID.mod, null, 'c1');
    const before = W()[k(ID.inv)].length;
    done(await run(`%dw ${ID.inv} ${before - 1}`, ID.mod, null, 'c1'), new RegExp(`Deleted warning #${before - 1} of \\*\\*inv`));
    assert.deepEqual(W()[k(ID.inv)].slice(-2).map((w) => w.reason), ['one', 'three']);
    replied(await run(`%dw ${ID.inv} 99`, ID.mod, null, 'c1'), /Usage: `%dw <user> \[number\]`.*1 to/);
    assert.deepEqual(await run(`%dw ${ID.inv}`, ID.user, null, 'c1'), ['deleted']); // needs Moderate Members
    done(await run(`%delwarn ${ID.inv}`, ID.mod, null, 'c1'), /Deleted all \d+ warning\(s\) of \*\*inv/);
    assert.equal(W()[k(ID.inv)], undefined);
    replied(await run(`%dw ${ID.inv}`, ID.mod, null, 'c1'), /has no warnings/);
    await run(`%n ${ID.inv} a`, ID.mod, null, 'c1'); await run(`%n ${ID.inv} b`, ID.mod, null, 'c1');
    const notes = N()[k(ID.inv)].map((n) => n.text);
    done(await run(`%dn ${ID.inv} 1`, ID.mod, null, 'c1'), /Deleted note #1 of/);
    assert.deepEqual(N()[k(ID.inv)].map((n) => n.text), notes.slice(1));
    done(await run(`%dn${ID.inv}`, ID.mod, null, 'c1'), /Deleted all/); // glued
    assert.equal(N()[k(ID.inv)], undefined);
  }],
  ['moderation history: kicks, bans, unbans and timeouts done in Fluxer itself are logged from the audit log', async () => {
    const who = '100000000000000077', A = () => JSON.parse(readFileSync(process.env.ONYX_ACTION_FILE))[`${guild.id}:${who}`] ?? [];
    const c = { user: { id: ID.bot }, users: new Map([[who, { username: 'raider' }]]) };
    const e = (actionType, extra = {}) => logAudit({ actionType, userId: ID.mod, targetId: who, reason: 'r', changes: [], ...extra }, { id: guild.id, members: new Map() }, c);
    const until = (ms) => [{ key: 'communication_disabled_until', newValue: ms && new Date(Date.now() + ms).toISOString() }];
    e(22); e(20); e(23); e(24, { changes: until(36e5) }); e(24, { changes: until(0) });
    e(24, { changes: [{ key: 'nick', newValue: 'x' }] }); // not a timeout
    e(22, { userId: ID.bot }); // the bot's own actions are logged by its commands
    assert.deepEqual(A().map((a) => [a.action, a.dur, a.by, a.names]), [['b', undefined, ID.mod, ['raider']], ['k', undefined, ID.mod, undefined], ['ub', undefined, ID.mod, undefined], ['t', '1h', ID.mod, undefined], ['ut', undefined, ID.mod, undefined]]);
  }],
  ['%l shows timeouts, kicks, bans and unbans from commands and AutoMod; undo takes them off', async () => {
    const A = () => JSON.parse(readFileSync(process.env.ONYX_ACTION_FILE))[`${guild.id}:${ID.user}`] ?? [];
    const n = A().length;
    await run(`%t ${ID.user} 2h being loud`, ID.mod, null, 'c1');
    assert.deepEqual(A().slice(n).map(({ action, dur, reason, by }) => [action, dur, reason, by]), [['t', '2h', 'being loud', ID.mod]]);
    assert.match((await run(`%l ${ID.user}`, ID.mod, null, 'c1'))[0], /• <t:\d+:d> 🔇 timed out for 2h by <@100000000000000002>: being loud/);
    await run('%u', ID.mod, null, 'c1');
    assert.equal(A().length, n); // undone: off the log
    automod.saveRules(guild.id, [automod.parseRule({ name: 'Bad', enabled: 'on', keywords: 'zzbad', timeout: '5m' }, 'r9').rule]);
    try { await run('zzbad', ID.user, null, 'c1'); } finally { automod.saveRules(guild.id, []); }
    assert.deepEqual(A().slice(n).map(({ action, dur, reason, by }) => [action, dur, reason, by]), [['t', '5m', 'AutoMod: Bad', ID.bot]]);
  }],
  ['automod member name rules: username, display name or nickname get a random nickname and a DM instead of a kick; message rules and names stay apart', async () => {
    const rule = (over) => automod.parseRule({ name: 'Names', type: 'member_name', enabled: 'on', regex: 'free\\s*nitro', block: 'on', alertChannel: '600000000000000001', kick: 'on', ...over }, 'r7').rule;
    assert.equal(rule().block, false); // nothing to delete
    const client = { user: { id: ID.bot }, channels: { send: async (id, t) => log.push(`send to ${id}: ${quiet(t)}`) } };
    const u = members[ID.user], saved = { ...u.user };
    automod.saveRules(guild.id, [rule()]);
    try {
      log = [];
      await automod.checkName(u, client);
      assert.deepEqual(log, []); // name is fine
      for (const set of [() => (u.user.globalName = 'FREE Nitro here'), () => (u.nick = 'freenitro')]) {
        set(); log = [];
        await automod.checkName(u, client);
        assert.match(log[0], /^nick user [A-Z][a-z]+[A-Z][a-z]+$/);
        assert.match(log[1], /^dm user: 🏷️ Your name isn't allowed in \*\*.*\*\* \(AutoMod: Names\), so I changed your nickname there to \*\*[A-Z][a-z]+[A-Z][a-z]+\*\*\. Please change your username or display name\. Attempting to bypass the filter will get you banned\.$/);
        assert(!log.some((x) => x.startsWith('kick')), log); // renamed instead
        assert.match(log.at(-1), /^send to 600000000000000001: 🛡️ AutoMod \*\*Names\*\* flagged the name of <@100000000000000003> \(renamed to [A-Z][a-z]+[A-Z][a-z]+\)\.\nMatched: /);
        log = []; assert.equal(await automod.checkName(u, client), 0); // the update from our own rename: not checked again
        assert.deepEqual(log, []);
        delete u.user.globalName; delete u.nick;
      }
      u.user.globalName = 'free nitro'; u.nick = 'John'; log = []; // staff gave a normal nickname: it hides the display name
      assert.equal(await automod.checkName(u, client), 0);
      assert.deepEqual(log, []);
      delete u.user.globalName; delete u.nick;
      const edit = u.edit;
      u.user.globalName = 'free nitro'; u.edit = async () => { throw new Error('Missing Permissions'); };
      try { log = []; await automod.checkName(u, client); } finally { u.edit = edit; delete u.user.globalName; }
      assert(log.includes('kick user (AutoMod: Names)'), log); // couldn't rename: kicked as before
      assert.match(log.at(-1), /\(couldn't rename .*, kicked\)/);
      u.user.globalName = 'free nitro';
      assert.deepEqual(await run('free nitro', ID.user, null, 'c1'), []); // a name rule doesn't check messages
      automod.saveRules(guild.id, [{ ...rule(), type: 'keyword' }]);
      log = []; await automod.checkName(u, client);
      assert.deepEqual(log, []); // a message rule doesn't check names
      const roles = u.roles;
      u.roles = { ...roles, roleIds: ['300000000000000001'] };
      automod.saveRules(guild.id, [rule({ exemptRoles: '300000000000000001' })]);
      try { log = []; await automod.checkName(u, client); } finally { u.roles = roles; }
      assert.deepEqual(log, []); // exempt role
    } finally { u.user = saved; automod.saveRules(guild.id, []); }
  }],
  ['notifications: look-alike names, impersonation, ban evasion, returning members, raids', async () => {
    const nt = await import('./notify.js');
    for (const [a, b] of [['Moderator', 'm0d3rator'], ['Nuno', 'nunó'], ['hello_world', 'He11o World'], ['admin', 'adrnin'], ['onyxbot', 'onyxbott']]) assert(nt.similar(a, b), `${a} ~ ${b}`);
    for (const [a, b] of [['bob', 'rob'], ['alice', 'bobby'], ['x', 'x'], ['moderator', 'mediator']]) assert(!nt.similar(a, b), `${a} !~ ${b}`);
    const G = '200000000000000077';
    const mk = (id, username, perms = [], extra = {}) => ({ id, user: { id, username, ...extra }, permissions: new Set(perms) });
    const staff = mk('100000000000000071', 'CoolMod', [P.ModerateMembers]);
    const g = { id: G, ownerId: '1', members: new Map([[staff.id, staff]]) };
    const join = (m, joined = true) => nt.checkMember({ ...m, guild: g }, joined);
    join(mk('100000000000000072', 'c00lmod'));
    join(mk('100000000000000073', 'someone', [], { globalName: 'Cool Mod' }));
    join(staff, false); // staff themselves: not flagged
    join(mk('100000000000000074', 'fine'));
    let l = nt.loadNotifications(G);
    assert.deepEqual(l.map((n) => [n.type, n.user, n.other]), [['impersonation', '100000000000000072', staff.id], ['impersonation', '100000000000000073', staff.id]]);
    const { logAction } = await import('./bot.js');
    logAction(G, '100000000000000075', { action: 'b', reason: 'x', by: ID.mod, names: ['Spammer99'] });
    logAction(G, '100000000000000076', { action: 'b', reason: 'x', by: ID.mod, names: ['unbanned1'] });
    logAction(G, '100000000000000076', { action: 'ub', reason: 'x', by: ID.mod });
    logAction(G, '100000000000000078', { action: 'k', reason: 'x', by: ID.mod });
    join(mk('100000000000000079', 'spammer_99'));
    join(mk('100000000000000080', 'unbanned1')); // unbanned since: fine
    join(mk('100000000000000078', 'back'));
    l = nt.loadNotifications(G).slice(2);
    assert.deepEqual(l.map((n) => [n.type, n.user, n.other]), [['ban_evasion', '100000000000000079', '100000000000000075'], ['returning', '100000000000000078', undefined]]);
    assert.match(l[1].text, /1 kick/);
    // Onyx's own timeouts and kicks (AutoMod, name rules) don't make a returning member; its bans do.
    g.members.me = { id: ID.bot };
    logAction(G, '100000000000000081', { action: 'k', reason: 'Impersonation name: change your name before you rejoin', by: ID.bot });
    logAction(G, '100000000000000081', { action: 't', dur: '1m', reason: 'AutoMod: blocked-words', by: ID.bot });
    logAction(G, '100000000000000082', { action: 'b', reason: 'AutoMod', by: ID.bot });
    join(mk('100000000000000081', 'renamed'));
    join(mk('100000000000000082', 'bannedbyonyx'));
    assert.deepEqual(nt.loadNotifications(G).slice(4).map((n) => [n.type, n.user]), [['returning', '100000000000000082']]);
    delete g.members.me;
    for (let i = 0; i < 12; i++) join(mk(`1000000000000009${String(i).padStart(2, '0')}`, `raider${i}`));
    assert.equal(nt.loadNotifications(G).filter((n) => n.type === 'raid').length, 1); // once, then quiet
    // Reaction spam: 10 different messages in a minute, in channels @everyone can write in.
    const SEND = P.ViewChannel | P.SendMessages, ow = (deny) => ({ toJSON: () => (deny ? [{ id: G, allow: '0', deny: String(P.SendMessages) }] : []) });
    g.roles = new Map([[G, { permissions: { bitfield: SEND } }]]);
    g.channels = new Map([['open', { name: 'general', permissionOverwrites: ow(false) }], ['ro', { name: 'news', permissionOverwrites: ow(true) }]]);
    const spam = () => nt.loadNotifications(G).filter((n) => n.type === 'reaction_spam');
    const r = (m, ch, i) => nt.checkReaction(g, m, m.id, ch, `msg${i}`);
    for (let i = 0; i < 20; i++) r(staff, 'open', i); // staff: fine
    const u = mk('100000000000000081', 'reacter');
    for (let i = 0; i < 20; i++) r(u, 'ro', i); // read-only channel: not counted
    for (let i = 0; i < 20; i++) r(u, 'open', i % 3); // same few messages: fine
    assert.equal(spam().length, 0);
    for (let i = 3; i < 20; i++) r(u, 'open', i);
    assert.deepEqual(spam().map((n) => [n.user, n.text]), [[u.id, 'Reacted to 10 different messages in a minute, in #general.']]); // once, then quiet
  }],
  ['automod: check everyone now pages through all members and applies member name rules', async () => {
    automod.saveRules(guild.id, [automod.parseRule({ name: 'Names', type: 'member_name', enabled: 'on', keywords: '*badname*', kick: 'on' }, 'r6').rule]);
    const mk = (i, username) => { const m = { ...members[ID.user], id: `1000000000000${String(i).padStart(5, '0')}`, user: { ...members[ID.user].user, username } }; m.kick = async () => { log.push(`kick ${username}`); delete m.user.username; }; m.edit = async () => { throw new Error('Missing Permissions'); }; return m; }; // can't rename: falls back to the kick // like the library: the user is forgotten after a kick
    const all = Array.from({ length: 1500 }, (_, i) => mk(i, i === 3 || i === 1200 ? `the_badname_${i}` : `ok${i}`));
    all.push({ ...mk(1600, 'badname_bot'), user: { ...mk(1600, 'x').user, username: 'badname_bot', bot: true } });
    const g = { ...guild, members: { ...guild.members, fetch: async ({ after }) => { const i = after ? all.findIndex((m) => m.id === after) + 1 : 0; return all.slice(i, i + 1000); } } };
    try {
      log = [];
      const p = await automod.checkAllNames(g, { user: { id: ID.bot }, channels: { send: async () => {} } }, {});
      assert.deepEqual([p.done, p.matched], [1501, 2]);
      assert.deepEqual(log.filter((x) => x.startsWith('kick')), ['kick the_badname_3', 'kick the_badname_1200']); // not the bot
      assert(!log.some((x) => x.startsWith('purge')), log); // a name kick doesn't purge messages
      const acts = JSON.parse(readFileSync(process.env.ONYX_ACTION_FILE))[`${guild.id}:${all[3].id}`];
      assert.deepEqual(acts.at(-1).names, ['the_badname_3']); // names saved even though the user is gone after the kick
    } finally { automod.saveRules(guild.id, []); }
  }],
  ['rate limit gate: a 429 pauses every request, requests are spaced, POSTs are not repeated', async () => {
    const { gate, limit } = await import('./ratelimit.js');
    const calls = [];
    let fail429 = 1, fail500 = 1;
    const rest = gate({ requestManager: { request: async (method, route) => {
      calls.push([route, Date.now()]);
      if (route === '/a' && fail429-- > 0) throw Object.assign(new Error('rate limited'), { name: 'RateLimitError', statusCode: 429, retryAfter: 0.3 });
      if (route === '/post' && fail500-- > 0) throw Object.assign(new Error('boom'), { statusCode: 500, isRetryable: true });
      return route;
    } } }).requestManager;
    const t0 = Date.now();
    const first = rest.request('GET', '/a');
    await new Promise((r) => setTimeout(r, 50)); // the 429 is in: now another route
    assert.equal(await rest.request('GET', '/b'), '/b');
    assert(Date.now() - t0 >= 300, 'other routes wait out the pause too');
    assert.equal(await first, '/a'); // retried after the pause
    assert.deepEqual(calls.map(([r]) => r).sort(), ['/a', '/a', '/b']);
    const gaps = calls.map(([, at]) => at).sort((a, b) => a - b);
    assert(gaps.every((at, i) => !i || at - gaps[i - 1] >= 19), gaps);
    assert(limit.last429);
    await assert.rejects(rest.request('POST', '/post'), /boom/); // a 500 on a POST: not repeated (it may have gone through)
    assert.equal(calls.filter(([r]) => r === '/post').length, 1);
    limit.pausedUntil = 0;
  }],
  ['kick cleanup only fetches the channels the user posted in recently', async () => {
    const { notePost, purge, tracking } = await import('./purge.js');
    const fetched = [];
    const ch = (id) => ({ id, name: id, isTextBased: () => true, messages: { fetch: async () => (fetched.push(id), new Map()) }, bulkDelete: async () => [] });
    const g = { id: '200000000000000055', channels: new Map(['x1', 'x2', 'x3'].map((id) => [id, ch(id)])) };
    const since = tracking.since;
    try {
      await purge(g, ID.user, 3600e3);
      assert.deepEqual(fetched.splice(0), ['x1', 'x2', 'x3']); // bot started inside the window: may have missed posts, so all
      tracking.since = 0;
      notePost(g.id, ID.user, 'x2');
      await purge(g, ID.user, 3600e3);
      assert.deepEqual(fetched.splice(0), ['x2']);
      await purge(g, ID.repeat, 3600e3);
      assert.deepEqual(fetched, []); // posted nowhere: nothing to fetch
    } finally { tracking.since = since; }
  }],
  ['catch-up: AutoMod checks messages missed while offline, once, without running commands', async () => {
    const { catchUp } = await import('./bot.js');
    const mk = (id, from, content) => ({ id, content, guild, channelId: 'c1', author: { id: from, bot: from === ID.bot }, member: members[from], client: { user: { id: ID.bot } }, delete: async () => log.push(`deleted ${id}`) });
    const all = [mk('900000000000000004', ID.user, 'zzbad late'), mk('900000000000000001', ID.user, 'zzbad old'), mk('900000000000000003', ID.user, 'fine'),
      mk('900000000000000005', ID.bot, 'zzbad bot'), mk('900000000000000006', ID.user, 'zzbad live'), mk('900000000000000007', ID.mod, `%k ${ID.user} x`)];
    const g = { ...guild, channels: new Map([['c1', { isTextBased: () => true, messages: { fetch: async ({ after }) => new Map(all.filter((m) => BigInt(m.id) > BigInt(after)).map((m) => [m.id, m])) } }], ['c3', { isTextBased: () => false }]]) };
    automod.saveRules(guild.id, [automod.parseRule({ name: 'Bad', enabled: 'on', keywords: 'zzbad', block: 'on' }, 'r8').rule]);
    try {
      log = [];
      const n = await catchUp({ guilds: new Map([[guild.id, g]]) }, {}, '900000000000000002', new Set(['900000000000000006']));
      assert.equal(n, 3); // late, fine, the command; not the old one, the bot's or the one handled live
      assert.deepEqual(log.filter((x) => x.startsWith('deleted')), ['deleted 900000000000000004']);
      assert(!log.some((x) => x.startsWith('kick')), log);
    } finally { automod.saveRules(guild.id, []); }
  }],
  ['forwards pick the user: the comment after a forward, a reply to a forward; once, for 2 minutes, per mod and channel', async () => {
    sources.orig = { id: 'orig', author: { id: ID.repeat }, delete: async () => log.push('deleted original') };
    const fwd = { messageReference: { channelId: 'c-general', messageId: 'orig', type: 1 } };
    const who = (l) => l[0]?.match(/📋 \*\*<@(\d+)>/)?.[1] ?? l.join(' | ');
    await run('', ID.mod2, null, 'c-staff', undefined, fwd); // the forward itself
    assert.equal(who(await run('%l', ID.mod2, null, 'c-staff')), ID.repeat); // its comment
    replied(await run('%l', ID.mod2, null, 'c-staff'), /^reply: Usage: `%l <user>`/); // used up
    await run('', ID.mod2, null, 'c-staff', undefined, fwd);
    replied(await run('%l', ID.mod, null, 'c-staff'), /^reply: Usage: `%l <user>`/); // another mod's forward isn't theirs
    assert.equal(who(await run(`%l ${ID.user}`, ID.mod2, null, 'c-staff')), ID.user); // a user typed wins
    const forwardMsg = { author: { id: ID.mod2 }, ...fwd, delete: async () => log.push('deleted forward') };
    assert.equal(who(await run('%l', ID.mod, null, 'c-staff', undefined, { referencedMessage: forwardMsg, messageReference: { channelId: 'c-staff', messageId: 'f1' } })), ID.repeat); // reply to a forward
    const now = Date.now;
    await run('', ID.mod2, null, 'c-staff', undefined, fwd);
    Date.now = () => now() + 121e3;
    try { replied(await run('%l', ID.mod2, null, 'c-staff'), /^reply: Usage: `%l <user>`/); } finally { Date.now = now; } // too late
    delete sources.orig;
  }],
  ['users by name: username#1234, username, display name or nickname; several: a numbered list to react to, deleted after', async () => {
    const hit = (userId, username, discriminator, globalName = null, nickname = null) => ({ userId, username, discriminator, globalName, nickname });
    const all = [hit(ID.repeat, 'Onyx', '4917'), hit(ID.user, 'LenokAcinonyx', '9975', 'onyx'), hit(ID.admin, 'TiakiScaptonyx', '1613', null, 'Hexl - DMS CLOSED'), hit(ID.inv, 'MicroBaryonyx', '0011', null, '! Hexl')];
    let searches = [];
    const search0 = guild.members.search;
    guild.members.search = async ({ query, limit, offset }) => (searches.push(query), { members: all.filter((h) => [h.username, h.globalName, h.nickname].some((n) => n?.toLowerCase().includes(query.toLowerCase()))).slice(offset, offset + limit), hasMore: false });
    const who = (l) => l.find((x) => x.startsWith('send: 📋'))?.match(/📋 \*\*<@(\d+)>/)?.[1] ?? l.join(' | ');
    // `pick`: what happens once the list is posted: a reaction or a reply, by whom.
    let pick = null, prompt = [];
    const bot = await import('./bot.js');
    channelSend = async (id, o) => {
      prompt.push(`post in ${id}: ${o.content} ${JSON.stringify(o.allowedMentions)}`, o.embeds);
      const c = lastClient, p = pick;
      setImmediate(() => {
        if (p?.emoji) c.emit('messageReactionAdd', { messageId: 'prompt1', channelId: id, userId: p.by, emoji: { name: p.emoji } });
        if (p?.text) c.emit('messageCreate', { channelId: id, author: { id: p.by }, content: p.text, messageReference: { messageId: p.ref ?? 'prompt1' }, delete: async () => prompt.push('delete reply') });
      });
      return { id: 'prompt1', react: async (e) => prompt.push(`react ${e}`), delete: async () => prompt.push('delete prompt') };
    };
    const pick0 = bot.PICK.ms;
    bot.PICK.ms = 50;
    members[ID.user].displayAvatarURL = () => 'https://cdn/avatar-user.png';
    try {
      assert.equal(who(await run('%l Onyx#4917', ID.mod, null, 'c1')), ID.repeat);
      assert.equal(who(await run('%l "Hexl - DMS CLOSED"', ID.mod, null, 'c1')), ID.admin); // a nickname with spaces, quoted
      assert.equal(who(await run('%l MICROBARYONYX', ID.mod, null, 'c1')), ID.inv); // any case
      assert.equal(who(await run('%l hexl', ID.mod, null, 'c1')), ID.inv); // nickname "! Hexl": decoration ignored
      assert.equal(who(await run('%l !hexl', ID.mod, null, 'c1')), ID.inv); // no space either
      assert.equal(who(await run('%l "! Hexl"', ID.mod, null, 'c1')), ID.inv); // exact
      const members0 = guild.members.values;
      guild.members.values = () => [{ user: { id: ID.mod2, username: 'mod2', discriminator: '0002', globalName: null }, nick: 'Fresh Nick' }][Symbol.iterator]();
      try { assert.equal(who(await run('%l "fresh nick"', ID.mod, null, 'c1')), ID.mod2); } finally { guild.members.values = members0; } // cached nickname not in the search index
      replied(await run('%l nobody', ID.mod, null, 'c1'), /No member is called \*\*nobody\*\*/);
      replied(await run('%l Onyx#0000', ID.mod, null, 'c1'), /No member is called \*\*Onyx#0000\*\*/);
      pick = { emoji: '2️⃣', by: ID.mod };
      let l = await run('%l onyx', ID.mod, null, 'c1'); // username Onyx and display name onyx
      assert.equal(who(l), ID.user);
      assert.equal(prompt[0], 'post in c1: ⚠️ 2 members are called **onyx**. React with the number of the one you mean, or reply to this message with it. {"parse":[]}');
      // Up to 5: an embed each. Display name + picture as the author, username in the footer; nobody mentioned.
      assert.deepEqual(prompt[1].map((e) => [e.title, e.author?.name, e.author?.icon_url ?? e.author?.iconURL, e.footer?.text]),
        [['1️⃣', 'Onyx', undefined, 'Onyx#4917'], ['2️⃣', 'onyx', 'https://cdn/avatar-user.png', 'LenokAcinonyx#9975']]);
      assert(!JSON.stringify(prompt).includes('<@'), 'no mentions');
      assert.deepEqual(prompt.slice(2).sort(), ['delete prompt', 'react 1️⃣', 'react 2️⃣']);
      prompt = []; pick = { text: ' 1 ', by: ID.mod }; // a reply with the number: picked, reply deleted too
      assert.equal(who(await run('%l onyx', ID.mod, null, 'c1')), ID.repeat);
      assert(prompt.includes('delete reply') && prompt.includes('delete prompt'), prompt);
      for (const p of [{ emoji: '1️⃣', by: ID.mod2 }, { text: '1', by: ID.mod2 }, { text: '3', by: ID.mod }, { text: '1', by: ID.mod, ref: 'other' }, { text: 'one', by: ID.mod }]) {
        prompt = []; pick = p; // someone else, out of range, not a reply to the list, not a number: ignored, so it times out
        replied(await run('%l onyx', ID.mod, null, 'c1'), /Nobody picked from the list for \*\*onyx\*\*/, JSON.stringify(p));
        assert(prompt.includes('delete prompt') && !prompt.includes('delete reply'), JSON.stringify(p));
      }
      assert.equal(lastClient.listenerCount('messageCreate') + lastClient.listenerCount('messageReactionAdd'), 0); // stopped listening
      pick = { emoji: '1️⃣', by: ID.mod };
      l = await run('%w onyx be nice', ID.mod, null, 'c1'); // the rest stays the reason
      done(l, /^send: ⚠️ Warned \*\*repeat\*\* \(warning #\d+\): be nice$/); // Onyx#4917 (ID.repeat), picked with 1️⃣
      // Short form %wx <name> [note]: the name is looked up, not the alias.
      done(await run('%wx MicroBaryonyx gif', ID.mod, null, 'c1', { actionAliases: 'x = timeout 1w NSFW content;' }), /Warned \*\*\S+\*\* \(warning #\d+\): NSFW content — gif$/);
      assert.equal(searches.at(-1), 'MicroBaryonyx');
      // More than 5: one embed, a field each.
      const six = Array.from({ length: 6 }, (_, i) => hit(`10000000000000010${i}`, `dup${i}`, `000${i}`, 'dup'));
      all.push(...six); prompt = []; pick = { emoji: '6️⃣', by: ID.mod };
      assert.equal(who(await run('%l dup', ID.mod, null, 'c1')), '100000000000000105');
      assert.equal(prompt[1].length, 1);
      assert.deepEqual(prompt[1][0].fields.map((f) => [f.name, f.value, f.inline]), six.map((h, i) => [`${bot.NUMBERS[i]} dup`, `dup${i}#000${i}`, true]));
      all.splice(-6);
      searches = [];
      assert.deepEqual(await run('%l onyx', ID.user, null, 'c1'), ['deleted']); // not a mod: refused as before, no search
      assert.deepEqual(searches, []);
      searches = []; await run('%l', ID.mod, ID.repeat, 'c1'); // a reply picks the user: names aren't looked up
      assert.deepEqual(searches, []);
    } finally { channelSend = null; guild.members.search = search0; bot.PICK.ms = pick0; delete members[ID.user].displayAvatarURL; }
  }],
  ['%l / %log / %history: posts the user\'s warnings and notes here; mods only', async () => {
    lastEmbeds = null;
    await run(`%l ${ID.repeat}`, ID.mod2, null, 'c1');
    const f = Object.fromEntries(lastEmbeds[0].fields.map((x) => [x.name, x]));
    assert(Object.values(f).every((x) => x.inline), 'inline fields');
    assert.deepEqual(['Username', 'Display name', 'Nickname', 'User ID', 'Account created', 'Joined server', 'Timed out', 'Record'].filter((k) => !f[k]), []);
    assert.equal(f['User ID'].value, `\`${ID.repeat}\``);
    assert.match(f.Record.value, /^\d+ warning\(s\), \d+ action\(s\), \d+ note\(s\)$/);
    await run(`%n ${ID.repeat} private thing`, ID.mod2, null, 'c1');
    let l = await run(`%l ${ID.repeat}`, ID.mod2, null, 'c1');
    assert.equal(l.length, 2, JSON.stringify(l));
    assert.match(l[0], /^send: 📋 \*\*<@100000000000000006>\*\* in \*\*Test Server\*\*: \d+ warning\(s\), \d+ other action\(s\), \d+ note\(s\)\n\*\*Warnings\*\*\n1\. <t:\d+:d> by <@\d+>: /);
    assert.match(l[0], /\*\*Notes\*\*\n(\d+\. .*\n)?\d+\. <t:\d+:d> by <@100000000000000007>: private thing$/);
    assert.equal(l[1], 'deleted');
    l = await run('%history', ID.mod2, ID.gone, 'c1'); // by reply, user who left
    assert.match(l[0], /^send: .*0 warning\(s\), \d+ other action\(s\), 1 note\(s\)\n\*\*Timeouts, kicks and bans\*\*\n• <t:\d+:d> 🔨 banned by <@\d+>: /);
    assert.deepEqual(await run(`%log ${ID.repeat}`, ID.user, null, 'c1'), ['deleted']); // non-mods: silently deleted
    const { historyText } = await import('./bot.js');
    const notes = JSON.parse(readFileSync(process.env.ONYX_NOTE_FILE));
    notes[`${guild.id}:${ID.admin}`] = Array.from({ length: 80 }, (_, i) => ({ text: `note ${i} ${'x'.repeat(30)}`, by: ID.mod, at: new Date().toISOString() }));
    writeFileSync(process.env.ONYX_NOTE_FILE, JSON.stringify(notes));
    const t = historyText(guild, ID.admin);
    assert(t.length <= 2000 && t.includes('older entries hidden') && t.includes('note 79') && !t.includes('note 0 '), t.length);
  }],
  ['glued argument: %p50, %k<@id>, %lID, %purge!all; ordinary words untouched', async () => {
    assert.deepEqual((await run('%p2', ID.mod, null, 'c1'))[0], 'purge m3,m1');
    assert.deepEqual((await run('%purge1', ID.mod, null, 'c1'))[0], 'purge m3');
    assert((await run(`%k<@${ID.user}> bye`)).includes('kick user (mod: bye)'));
    assert((await run(`%mute${ID.user} 5m x`)).includes('timeout user 300000ms (mod: x)'));
    assert.match((await run(`%l${ID.user}`, ID.mod, null, 'c1'))[0], /^send: 📋/);
    assert.deepEqual(await run('%p!all', ID.user, null, 'c1'), ['deleted']); // still needs the permission
    for (const c of ['%hello', '%kitty', '%warning', '%p5x', '%bob', '%l12']) assert.deepEqual(await run(c, ID.mod, null, 'c1'), [], c);
  }],
  ['insights: counts joins, leaves, messages, active members and busiest channels; saves to file', async () => {
    const ins = await import('./insights.js');
    ins.onJoin('g9'); ins.onJoin('g9'); ins.onLeave('g9');
    ins.onMessage('g9', 'ch1', 'u1'); ins.onMessage('g9', 'ch1', 'u1'); ins.onMessage('g9', 'ch2', 'u2');
    const s = ins.summary('g9', 7);
    assert.deepEqual([s.joins, s.leaves, s.messages, s.active], [2, 1, 3, 2]);
    assert.deepEqual(s.channels, [['ch1', 2], ['ch2', 1]]);
    assert.equal(ins.daily('g9', 14).length, 14);
    assert.equal(ins.daily('g9', 14).at(-1)[1], 3);
    assert.deepEqual(ins.summary('nope', 7).messages, 0);
    ins.flush();
    assert.equal(Object.values(JSON.parse(readFileSync(process.env.ONYX_INSIGHT_FILE, 'utf8')).g9)[0].messages, 3);
  }],
  ['automod JSON: round-trips the stored rules, same checks as the form, new ids for new rules', async () => {
    const stored = [automod.parseRule({ name: 'Slurs', enabled: 'on', keywords: 'a\nb', block: 'on', exemptRoles: '300000000000000001' }, 'keep1').rule];
    assert.deepEqual(automod.parseRulesJson(JSON.stringify(stored)).rules, stored); // what the page shows saves back unchanged
    const { rules } = automod.parseRulesJson(JSON.stringify([...stored, { name: 'Pings', type: 'mention_spam', mentionLimit: 5, enabled: true, alertChannel: '600000000000000001' }]));
    assert.equal(rules[1].type, 'mention_spam');
    assert.equal(rules[1].block, false);
    assert.match(rules[1].id, /^[0-9a-f]{12}$/);
    for (const [json, re] of [['{', /Invalid JSON/], ['{}', /must be an array/], ['[1]', /Rule 1 must be an object/],
      [JSON.stringify([{ name: 'x', keywords: ['k'] }]), /Rule 1 \(x\): Choose at least one thing to happen/],
      [JSON.stringify([...stored, { name: 'bad', keywords: [], block: true }]), /Rule 2 \(bad\): This rule needs/]]) {
      assert.match(automod.parseRulesJson(json).error, re, json);
    }
    const dup = automod.parseRulesJson(JSON.stringify([stored[0], stored[0]])).rules; // copied rule: second gets a new id
    assert.notEqual(dup[0].id, dup[1].id);
  }],
  ['ticket: a ticket channel deleted by hand does not block a new one', async () => {
    await run('%open first', ID.mod);
    const l = await run('%open second', ID.mod); // tick1 never added to openChannels: gone
    replied(l, /Ticket opened/);
  }],
  ['ticket panel: 🎫 on a panel opens a ticket and removes the reaction; for anyone, even with no role; other messages and emoji do nothing', async () => {
    const { onTicketReaction } = await import('./tickets.js');
    writeFileSync(process.env.ONYX_TICKET_FILE, '{}');
    const client = { user: { id: ID.bot }, channels: {
      fetch: async () => Promise.reject(new Error('Unknown channel')),
      fetchMessage: async (c, m) => ({ removeReaction: async (e, u) => log.push(`unreact ${m} ${e} ${u}`) }),
      send: async (id, t) => log.push(`send to ${id}: ${quiet(t)}`),
    } };
    const guilds = { [guild.id]: { ticketCategory: 'cat-t', ticketPanels: ['panel1'] } };
    const react = async (from, messageId = 'panel1', name = '🎫') => {
      log = [];
      await onTicketReaction(client, { emoji: { name }, userId: from, messageId, channelId: 'c1', reaction: { guild }, member: members[from] }, guilds);
      await new Promise((r) => setTimeout(r, 0)); // the reaction removal isn't awaited
      return log;
    };
    const l = await react(ID.user);
    assert(l.some((x) => x.startsWith('create 🔴・user type0 in cat-t')), JSON.stringify(l));
    assert(l.includes(`unreact panel1 🎫 ${ID.user}`), l);
    assert.equal(JSON.parse(readFileSync(process.env.ONYX_TICKET_FILE)).tick1.owner, ID.user);
    assert.deepEqual(await react(ID.user, 'other'), []);
    assert.deepEqual(await react(ID.user, 'panel1', '👍'), []);
    assert.deepEqual(await react(ID.bot), []);
    writeFileSync(process.env.ONYX_TICKET_FILE, '{}');
    const n = await react(ID.norole); // no role: still gets a ticket
    assert(n.some((x) => x.startsWith('create 🔴・norole')), JSON.stringify(n));
    // ...and can close it, but no other command (not even %close elsewhere).
    assert.deepEqual(await run('%close', ID.norole, null, 'c-general'), []);
    assert.deepEqual(await run('%help', ID.norole, null, 'tick1'), []);
    openChannels.add('tick1');
    assert.deepEqual(await run('%close', ID.norole, null, 'tick1'), ['delete channel tick1']);
    writeFileSync(process.env.ONYX_TICKET_FILE, '{}');
  }],
  ['ticket: closes itself if nobody writes in its first 10 minutes, or for 3 days; pinned ones stay; older tickets use their newest message', async () => {
    const { closeIdleTickets } = await import('./tickets.js');
    const T = () => JSON.parse(readFileSync(process.env.ONYX_TICKET_FILE)), min = 60e3, day = 864e5, t0 = Date.parse('2026-11-25T12:00:00Z');
    const iso = (ms) => new Date(ms).toISOString(), idAt = (ms) => String((BigInt(ms) - 1420070400000n) << 22n);
    const client = { channels: { fetch: async (id) => (id === 'gone' ? Promise.reject(new Error('Unknown channel')) : { lastMessageId: id === 'old' ? idAt(t0 - 2 * day) : null, delete: async () => log.push(`delete channel ${id}`) }) } };
    const sweep = async (now, guilds = {}) => { log = []; await closeIdleTickets(client, guilds, now); return log.sort(); };
    writeFileSync(process.env.ONYX_TICKET_FILE, JSON.stringify({
      quiet: { owner: ID.user, at: iso(t0), lastAt: iso(t0), spoken: false }, // new, nobody wrote
      talked: { owner: ID.user, at: iso(t0), lastAt: iso(t0 + 5 * min), spoken: true },
      pinned: { owner: ID.user, at: iso(t0), lastAt: iso(t0), spoken: false, pinned: true },
      old: { owner: ID.user, at: iso(t0 - 9 * day) }, // from before: newest message 2 days ago
      gone: { owner: ID.user, at: iso(t0 - 9 * day) },
    }));
    assert.deepEqual(await sweep(t0 + 9 * min), []);
    assert.equal(T().old.lastAt, iso(t0 - 2 * day)); // worked out from its newest message, once
    assert.deepEqual(await sweep(t0 + 10 * min), ['delete channel quiet']);
    assert.deepEqual(Object.keys(T()).sort(), ['gone', 'old', 'pinned', 'talked']);
    assert.deepEqual(await sweep(t0 + day - 1), []); // old: 3 days since its newest message at t0 + 1 day
    assert.deepEqual(await sweep(t0 + day), ['delete channel old']);
    assert.deepEqual(await sweep(t0 + 5 * min + 3 * day), ['delete channel talked']);
    assert.deepEqual(await sweep(t0 + 30 * day), []); // pinned stays; a deleted channel is just skipped
    assert.deepEqual(Object.keys(T()).sort(), ['gone', 'pinned']);
    // Settings: other lengths, off, pinned too.
    const g = (o) => ({ [guild.id]: o });
    writeFileSync(process.env.ONYX_TICKET_FILE, JSON.stringify({
      a: { guild: guild.id, at: iso(t0), lastAt: iso(t0), spoken: false }, b: { guild: guild.id, at: iso(t0), lastAt: iso(t0), spoken: true, pinned: true } }));
    assert.deepEqual(await sweep(t0 + 10 * min, g({ ticketSilentClose: '1h' })), []);
    assert.deepEqual(await sweep(t0 + 9 * day, g({ ticketSilentClose: '', ticketIdleClose: 'off' })), []); // both off
    assert.deepEqual(await sweep(t0 + 2 * day, g({ ticketSilentClose: 'off', ticketIdleClose: '1d', ticketPinnedClose: true })), ['delete channel a', 'delete channel b']);
    // A message keeps it alive and marks it spoken.
    writeFileSync(process.env.ONYX_TICKET_FILE, JSON.stringify({ tick1: { owner: ID.user, at: iso(Date.now()), lastAt: iso(Date.now()), spoken: false } }));
    await run('hello?', ID.user, null, 'tick1');
    assert.equal(T().tick1.spoken, true);
    assert.deepEqual(await sweep(Date.now() + 11 * min), []);
    writeFileSync(process.env.ONYX_TICKET_FILE, '{}');
  }],
  ['ticket settings: new-ticket prefix and close reaction can be changed or turned off; open tickets keep theirs', async () => {
    const { onTicketReaction } = await import('./tickets.js');
    const client = { user: { id: ID.bot }, channels: {
      fetch: async (id) => ({ name: channelNames[id], edit: async (o) => log.push(`edit channel ${id} ${o.name}`), delete: async () => log.push(`delete channel ${id}`) }),
      fetchMessage: async (c, m) => ({ removeReaction: async (e, u) => log.push(`unreact ${m} ${e} ${u}`) }),
      send: async (id, t) => (log.push(`send to ${id}: ${quiet(t)}`), { id: 'welcome1', react: async (e) => log.push(`react welcome1 ${e}`) }),
    } };
    const react = async (opts, from = ID.user, name = '🎫', messageId = 'panel1', channelId = 'c1') => {
      log = [];
      await onTicketReaction(client, { emoji: { name }, userId: from, messageId, channelId, reaction: { guild }, member: members[from] }, { [guild.id]: { ticketPanels: ['panel1'], ...opts } });
      await new Promise((r) => setTimeout(r, 0));
      return log;
    };
    writeFileSync(process.env.ONYX_TICKET_FILE, '{}');
    let l = await react({ ticketNewPrefix: '⭐', ticketCloseEmoji: '🔒' });
    assert(l[0].startsWith('create ⭐user '), l[0]);
    assert(l.includes('react welcome1 🔒') && l.some((x) => x.includes('react below with 🔒 to close it as completed')), JSON.stringify(l));
    assert.deepEqual(await react({}, ID.user, '✅', 'welcome1', 'tick1'), []); // not this ticket's emoji
    channelNames.tick1 = '⭐ticket-user';
    openChannels.add('tick1');
    try { assert.deepEqual(await run('on it', ID.mod, null, 'tick1'), ['edit channel tick1 {"name":"⚫・ticket-user","reason":"Ticket answered"}']); } // its own prefix comes off
    finally { openChannels.delete('tick1'); }
    assert.deepEqual(await react({ ticketCloseEmoji: '❌' }, ID.user, '🔒', 'welcome1', 'tick1'), ['delete channel tick1']); // keeps the emoji it opened with
    writeFileSync(process.env.ONYX_TICKET_FILE, '{}');
    l = await react({ ticketNewPrefix: '', ticketCloseEmoji: '', ticketNotPlannedEmoji: '' }); // all off
    assert(l[0].startsWith('create user '), l[0]);
    assert(!l.some((x) => x.startsWith('react')) && l.some((x) => x.endsWith('Use `%close` here to close it.')), JSON.stringify(l));
    const t = JSON.parse(readFileSync(process.env.ONYX_TICKET_FILE)).tick1;
    assert.equal(t.closeMsg, undefined);
    assert.equal(t.newPrefix, '');
    delete channelNames.tick1;
    writeFileSync(process.env.ONYX_TICKET_FILE, '{}');
    log = []; // a double click on 🎫: one ticket
    const p = { emoji: { name: '🎫' }, userId: ID.user, messageId: 'panel1', channelId: 'c1', reaction: { guild }, member: members[ID.user] };
    await Promise.all([1, 2].map(() => onTicketReaction(client, p, { [guild.id]: { ticketPanels: ['panel1'] } })));
    assert.equal(log.filter((x) => x.startsWith('create ')).length, 1, JSON.stringify(log));
    writeFileSync(process.env.ONYX_TICKET_FILE, '{}');
  }],
  ['ticket: ❌ on its first message closes it, for the opener or staff; anyone else\'s ❌ is taken off', async () => {
    const { onTicketReaction } = await import('./tickets.js');
    writeFileSync(process.env.ONYX_TICKET_FILE, '{}');
    const client = { user: { id: ID.bot }, channels: {
      fetch: async (id) => ({ delete: async () => log.push(`delete channel ${id}`) }),
      fetchMessage: async (c, m) => ({ removeReaction: async (e, u) => log.push(`unreact ${m} ${e} ${u}`) }),
      send: async (id, t) => (log.push(`send to ${id}: ${quiet(t)}`), { id: 'welcome1', react: async (e) => log.push(`react welcome1 ${e}`) }),
    } };
    const guilds = { [guild.id]: { ticketPanels: ['panel1'] } };
    const react = async (from, name, messageId = 'welcome1', channelId = 'tick1') => {
      log = [];
      await onTicketReaction(client, { emoji: { name }, userId: from, messageId, channelId, reaction: { guild }, member: members[from] }, guilds);
      await new Promise((r) => setTimeout(r, 0));
      return log;
    };
    const open = async () => { writeFileSync(process.env.ONYX_TICKET_FILE, '{}'); return react(ID.user, '🎫', 'panel1', 'c1'); };
    assert((await open()).includes('react welcome1 ❌')); // the bot puts the ❌ on its welcome message
    assert.equal(JSON.parse(readFileSync(process.env.ONYX_TICKET_FILE)).tick1.closeMsg, 'welcome1');
    assert.deepEqual(await react(ID.bot, '❌'), []); // the bot's own ❌
    assert.deepEqual(await react(ID.admin, '❌'), [`unreact welcome1 ❌ ${ID.admin}`]); // not the opener, not staff
    assert.deepEqual(await react(ID.user, '❌', 'other'), []); // another message in the ticket
    assert.deepEqual(await react(ID.user, '❌', 'welcome1', 'c-general'), []); // not a ticket
    assert.deepEqual(await react(ID.user, '❌'), ['delete channel tick1']); // the opener
    assert.deepEqual(JSON.parse(readFileSync(process.env.ONYX_TICKET_FILE)), {});
    await open();
    assert.deepEqual(await react(ID.mod, '❌'), ['delete channel tick1']); // staff
    assert((await open()).includes('react welcome1 ✅')); // ✅ closes as completed, ❌ as not planned (in the transcript)
    assert.deepEqual(await react(ID.mod, '✅'), ['delete channel tick1']);
    // 🚨 by staff: 🟡・ in the name until another staff member writes; anyone else's 🚨 just comes off.
    await open();
    const named = { name: '🔴・ticket-user', edit: async (o) => log.push(`rename ${o.name}`), delete: async () => log.push('delete channel tick1'),
      messages: { fetch: async () => new Map([['m1', { author: { id: ID.user } }], ['m2', { author: { id: ID.admin } }], ['m3', { author: { id: ID.bot, bot: true } }]]) } };
    const fetch0 = client.channels.fetch;
    client.channels.fetch = async () => named;
    try {
      assert.deepEqual(await react(ID.user, '🚨'), [`unreact welcome1 🚨 ${ID.user}`]);
      const l = await react(ID.mod, '🚨');
      assert.deepEqual(l.slice(0, 2), [`unreact welcome1 🚨 ${ID.mod}`, 'rename 🟡・ticket-user'], JSON.stringify(l));
      assert.match(l[2], /🚨 <@.*> asked another staff member to take a look at this ticket/);
      assert.deepEqual(JSON.parse(readFileSync(process.env.ONYX_TICKET_FILE)).tick1.urgent, { by: ID.mod, seen: [ID.mod, ID.user, ID.admin] });
      // Only someone who hadn't written in it (not the opener, the marker or staff already in it) turns 🟡 back to ⚫.
      const { noteTicketReply } = await import('./tickets.js');
      const say = async (id) => { log = []; named.name = '🟡・ticket-user'; await noteTicketReply({ channelId: 'tick1', author: { id }, client }); return log; };
      for (const id of [ID.user, ID.mod, ID.admin]) assert.deepEqual(await say(id), [], id);
      assert.deepEqual(await say(ID.owner), ['rename ⚫・ticket-user']);
      assert.equal(JSON.parse(readFileSync(process.env.ONYX_TICKET_FILE)).tick1.urgent, undefined);
    } finally { client.channels.fetch = fetch0; }
    // A ticket opened before there were two: only its ❌ closes it.
    writeFileSync(process.env.ONYX_TICKET_FILE, JSON.stringify({ tick1: { owner: ID.user, guild: guild.id, closeMsg: 'welcome1', closeEmoji: '❌' } }));
    assert.deepEqual(await react(ID.user, '✅'), []);
    assert.deepEqual(await react(ID.user, '❌'), ['delete channel tick1']);
    writeFileSync(process.env.ONYX_TICKET_FILE, '{}');
  }],
  ['join to create: private until the creator joins, deleted when the creator leaves', async () => {
    log = [];
    const hub = '400000000000000001';
    const hubOverwrites = [{ id: 'g1', type: 0, allow: '0', deny: '1049600' }, { id: 'r1', type: 0, allow: '1049600', deny: '0' }];
    const vguild = {
      channels: new Map([[hub, { parentId: 'cat1', permissionOverwrites: { toJSON: () => hubOverwrites } }]]),
      members: { resolve: async (id) => ({ user: { username: members[id].user.username }, move: async (ch, conn) => log.push(`move ${id} ${ch} ${conn}`) }) },
      createChannel: async (o) => (log.push(`create ${o.name} type${o.type} in ${o.parentId} ${JSON.stringify(o.permissionOverwrites)}`), { id: 'tmp1' }),
    };
    const client = { user: { id: ID.bot }, guilds: new Map([['g1', vguild]]), rest: { patch: async (route, o) => log.push(`patch ${route} ${JSON.stringify(o.body)}`) }, channels: { fetch: async (id) => ({
      delete: async () => log.push(`delete ${id}`), edit: async (o) => log.push(`edit ${id} ${JSON.stringify(o.permissionOverwrites)}`),
    }) } };
    const st = (user, channel) => ({ guild_id: 'g1', user_id: user, connection_id: 'c', channel_id: channel });
    const hubs = voice.parseHubs(`${hub}, junk`);
    await voice.onVoiceState(client, st(ID.user, hub), hubs);
    const priv = [{ id: 'g1', type: 0, allow: '0', deny: '1049600' }, { id: 'r1', type: 0, allow: '0', deny: '1049600' }, { id: ID.user, type: 1, allow: '1049600', deny: '0' }];
    assert.deepEqual(log, [`create user's channel type2 in cat1 ${JSON.stringify(priv)}`, `patch /guilds/g1/channels [{"id":"tmp1","preceding_sibling_id":"${hub}"}]`, `move ${ID.user} tmp1 c`]);
    await voice.onVoiceState(client, st(ID.user, 'tmp1'), hubs); // the move lands: opened up
    assert.equal(log.at(-1), `edit tmp1 ${JSON.stringify(hubOverwrites)}`);
    await voice.onVoiceState(client, st(ID.mod, 'tmp1'), hubs); // a friend joins
    await voice.onVoiceState(client, st(ID.mod, null), hubs); // friend leaves: creator still there
    assert(!log.includes('delete tmp1'), log);
    assert.deepEqual(Object.keys(JSON.parse(readFileSync(process.env.ONYX_VOICE_FILE))), ['tmp1']);
    await voice.onVoiceState(client, st(ID.mod, 'tmp1'), hubs); // friend is back
    await voice.onVoiceState(client, st(ID.user, null), hubs); // creator leaves: deleted, friend gets disconnected
    assert.equal(log.at(-1), 'delete tmp1');
    assert.deepEqual(JSON.parse(readFileSync(process.env.ONYX_VOICE_FILE)), {});
    await voice.onVoiceState(client, st(ID.mod, null), hubs); // the disconnect event for the friend: no second delete
    assert.equal(log.filter((l) => l === 'delete tmp1').length, 1);
  }],
  ['👀 on a command while it runs, removed after; not for members with no role', async () => {
    const eyes = { react: async (e) => log.push(`react ${e}`), removeReaction: async (e) => log.push(`unreact ${e}`) };
    let l = await run('%help', ID.mod, null, 'c1', {}, eyes);
    assert.equal(l[0], 'react 👀', JSON.stringify(l));
    assert.equal(l.at(-1), 'unreact 👀', l); // after the command's own output
    l = await run(`%w ${ID.repeat} be nice`, ID.mod, null, 'c1', {}, eyes);
    assert(l.includes('react 👀') && l.includes('deleted') && !l.includes('unreact 👀'), l); // deleted: not taken off
    l = await run('%l', ID.norole, ID.repeat, 'c1', {}, eyes);
    assert(!l.some((x) => x.includes('👀')), l);
  }],
  ['%ax <note> by reply: the alias plus a note, no user typed; admins cannot be timed out', async () => {
    const opts = { actionAliases: 'x! = ban Serious NSFW content;\nx = timeout 1w NSFW content; ban;\na = kick Unsolicited advertising; ban;' };
    const l = await run('%ax bowser fart gif', ID.mod2, ID.repeat, 'c1', opts);
    assert(l.some((x) => /^timeout repeat 604800000ms \(mod2: NSFW content \(violation #\d\) — bowser fart gif\)$/.test(x)), l);
    assert(l.includes('deleted replied'), l);
    for (const c of [`%%y ${ID.repeat} gif`, `%% y ${ID.repeat} gif`]) { // %%y = %ay
      const r = await run(c, ID.mod2, null, 'c1', { actionAliases: 'y = timeout 1h Spam' });
      assert(r.includes('timeout repeat 3600000ms (mod2: Spam — gif)'), c + JSON.stringify(r));
    }
    replied(await run('%ax bowser fart gif', ID.mod2, null, 'c1', opts), /No member is called \*\*bowser\*\*/); // no reply: bowser is taken as a name
    replied(await run('%ax', ID.mod2, null, 'c1', opts), /Usage: `%a <user> <alias> \[note\]`, or reply/);
    for (const [c, re] of [['%wx bowser fart gif', /Warned \*\*repeat\*\* \(warning #\d+\): NSFW content \(violation #\d\) — bowser fart gif$/],
      [`%kx ${ID.repeat} bowser fart gif`, /Kicked \*\*repeat\*\*: NSFW content \(violation #\d\) — bowser fart gif$/]]) {
      const r = await run(c, ID.mod2, c.startsWith('%wx') ? ID.repeat : null, 'c1', opts);
      assert(r.some((x) => re.test(x)), JSON.stringify(r)); // the command's action, the alias's reason, plus the note
    }
    done(await run(`%w ${ID.repeat} x is fun`, ID.mod2, null, 'c1', opts), /: x is fun$/); // typed out (not a short form): just a reason
    members[ID.repeat].permissions.add(P.Administrator);
    try { replied(await run(`%t ${ID.repeat} 1m x`, ID.mod, null, 'c1'), /Administrators can't be timed out/); } finally { members[ID.repeat].permissions.delete(P.Administrator); }
  }],
  ['repo scan: finds repo links; malicious times out 24h, dangerous deletes, staff, off and no key are skipped, one scan per repo', async () => {
    const rs = await import('./reposcan.js');
    assert.deepEqual(rs.repoLinks('see https://github.com/Evil/Stealer.git, and github.com/a-b/c_d.js! also https://github.com/topics/x https://github.com/orgs/y/z https://gist.github.com/u/1'), ['evil/stealer', 'a-b/c_d.js']);
    const f = (path, malicious) => ({ path, sha256: 'ab'.repeat(32), malicious, suspicious: 0 });
    const reports = { 'evil/stealer': { level: 'malicious', files: [f('release v1: Loader.exe', 40), f('run.bat', 0)], skipped: 2 }, 'meh/sus': { level: 'dangerous', files: [f('tool.exe', 2)], skipped: 0 }, 'fine/ok': { level: 'clean', files: [], skipped: 0 } };
    const scanned = [];
    const run0 = rs.scanner.run;
    rs.scanner.run = async (repo, keys) => (scanned.push([repo, keys.virustotalKey]), reports[repo]);
    const opts = { repoScan: true, repoScanAlert: '600000000000000001', virustotalKey: 'vtkey' };
    const send = async (content, from, o = opts) => {
      log = [];
      await rs.checkRepos({ content, author: { id: from, bot: false }, guild, member: members[from], channelId: 'c1',
        client: { user: { id: ID.bot }, channels: { send: async (id, t) => log.push(`send to ${id}: ${quiet(t)}`) } }, delete: async () => log.push('deleted') }, o);
      return log;
    };
    try {
      assert.deepEqual(await send('try https://github.com/fine/ok', ID.user), []);
      let l = await send('cool tool github.com/Evil/Stealer', ID.user);
      assert.equal(l[0], 'deleted');
      assert(l.includes('timeout user 86400000ms (Repo scan: Malicious GitHub repo (github.com/evil/stealer: release v1: Loader.exe flagged by 40 VirusTotal engines))'), l);
      assert(!l.some((x) => x.startsWith('ban')), l);
      const warn = l.find((x) => x.startsWith('send to c1: '));
      assert.match(JSON.parse(warn.slice(12)).content, /^# ❌ <@\d+>, the GitHub link you posted earlier had malware\.\n## Don't download or run anything from it\.\nThis is about the link to <https:\/\/github\.com\/evil\/stealer> you posted <t:\d+:R> \(<t:\d+:f>\)\. Links are checked for malware after they're posted, which can take a while, so this can happen when you're not online\. For the community's safety, you have been timed out for 24h and your message was removed\.$/);
      assert.deepEqual(JSON.parse(warn.slice(12)).allowedMentions, { users: [ID.user] });
      assert.match(l.at(-1), /^send to 600000000000000001: 🧪 \*\*Repo scan:\*\* <@100000000000000003> posted <https:\/\/github.com\/evil\/stealer> in <#\S+> at <t:\d+:f>: \*\*malicious\*\*.*timed the author out for 24h\.\n⚠️ Only 2 of 4 executable\/script file\(s\) were checked \(the rest are over 100 MB or past the 10-file limit\), so this isn't the full picture\.\nFlagged:\n`release v1: Loader.exe`: 40 engines <https:\/\/www.virustotal.com\/gui\/file\/(ab){32}>$/);
      const acts = JSON.parse(readFileSync(process.env.ONYX_ACTION_FILE))[`${guild.id}:${ID.user}`];
      assert.deepEqual([acts.at(-1).action, acts.at(-1).dur], ['t', '24h']); // on %l and the history
      l = await send('github.com/meh/sus', ID.repeat);
      assert.equal(l[0], 'deleted');
      assert(!l.some((x) => x.startsWith('timeout') || x.startsWith('ban')), l);
      assert(l.some((x) => /^dm repeat: 🛡️ .*VirusTotal flags/.test(x)), l);
      assert(l.some((x) => x.includes(`# ⚠️ <@${ID.repeat}>, a file in the GitHub link you posted earlier was flagged`) && x.endsWith(`For the community's safety, your message was removed.\",\"allowedMentions\":{\"users\":[\"${ID.repeat}\"]}}`)), l); // dangerous: no timeout
      assert.deepEqual(await send('github.com/evil/stealer', ID.mod), []); // staff: not checked
      const pinged = { ...opts, repoScanPing: '300000000000000077' };
      const sent = JSON.parse((await send('github.com/evil/stealer', ID.user, pinged)).at(-1).replace(/^send to 600000000000000001: /, ''));
      assert.match(sent.content, /^<@&300000000000000077> 🧪 \*\*Repo scan:\*\* .*\*\*malicious\*\*/); // malicious: the role is mentioned
      assert.deepEqual(sent.allowedMentions, { roles: ['300000000000000077'] }); // and only it
      assert.match((await send('github.com/meh/sus', ID.repeat, pinged)).at(-1), /^send to 600000000000000001: 🧪 \*\*Repo scan:\*\* .*\*\*dangerous\*\*/); // dangerous: no mention
      assert.deepEqual(await send('github.com/evil/stealer', ID.user, { ...opts, repoScan: false }), []); // turned off
      assert.deepEqual(await send('github.com/other/repo', ID.user, { ...opts, virustotalKey: undefined }), []); // no key: nothing scanned
      // Punishment scripts: escalating per member and level; empty = none; checked on save.
      const esc = { ...opts, repoScanDangerous: 'warn Sketchy repo; kick' };
      l = await send('github.com/meh/sus', ID.inv, esc);
      assert(l.includes('dm inv: ⚠️ You were warned in **Test Server**: Sketchy repo (violation #1) (github.com/meh/sus: tool.exe flagged by 2 VirusTotal engines)'), JSON.stringify(l));
      assert(l.some((x) => x.includes('you have been warned and your message was removed.')), JSON.stringify(l));
      l = await send('github.com/meh/sus', ID.inv, esc);
      assert(l.some((x) => /^kick inv \(Repo scan: Sketchy repo \(violation #2\) \(github.com\/meh\/sus/.test(x)), JSON.stringify(l));
      assert.match(l.at(-1), /kicked the author\./);
      l = await send('github.com/evil/stealer', ID.user, { ...opts, repoScanMalicious: '' });
      assert(!l.some((x) => x.startsWith('timeout')) && l.some((x) => x.includes("For the community's safety, your message was removed.")), JSON.stringify(l));
      assert.equal(rs.badPunishScript(''), null);
      assert.equal(rs.badPunishScript('ban Malware; expires 30d'), null);
      assert(rs.badPunishScript('nuke them'));
      assert.deepEqual(scanned, [['fine/ok', 'vtkey'], ['evil/stealer', 'vtkey'], ['meh/sus', 'vtkey']]); // evil/stealer once: cached
      const saved = JSON.parse(readFileSync(process.env.ONYX_REPOSCAN_FILE));
      assert.deepEqual(Object.keys(saved).sort(), ['_files', '_quota', '_whitelist', 'evil/stealer', 'fine/ok', 'meh/sus']); // kept across restarts
    } finally { rs.scanner.run = run0; }
  }],
  ['%gh check: shows a repo\'s stats and VirusTotal hits; mods only, needs the key', async () => {
    const rs = await import('./reposcan.js');
    const run0 = rs.scanner.run;
    rs.scanner.run = async () => ({ level: 'dangerous', skipped: 1, stats: { stars: 7, forks: 2, created: '2024-01-01T00:00:00Z', pushed: '2025-06-01T00:00:00Z', release: 'v2', desc: 'a lab' },
      files: [{ path: 'x.exe', sha256: 'cd'.repeat(32), malicious: 3, suspicious: 1 }, { path: 'ok.py', sha256: 'ef'.repeat(32), malicious: 0, suspicious: 0 }] });
    try {
      const edits = { send: async (t) => (log.push(`send: ${t}`), { edit: async (o) => log.push(`edit: ${o.content}`) }) };
      const l = await run('%gh check https://github.com/Some/Lab', ID.mod, null, 'c1', { virustotalKey: 'vk' }, edits);
      assert.equal(l.length, 2, l); // one message: "Scanning…", then edited
      assert.match(l[0], /^send: 🔎 Scanning/);
      assert.match(l[1], /^edit: 🧪 \*\*<https:\/\/github.com\/some\/lab>\*\*: \*\*dangerous\*\*\n⭐ 7 · 🍴 2 · created <t:1704067200:D> .*latest release `v2`\n> a lab\n⚠️ Only 2 of 3 executable\/script file\(s\) were checked \(the rest are over 100 MB or past the 10-file limit\), so this isn't the full picture\.\nHits:\n`x.exe`: 3 malicious, 1 suspicious <https:\/\/www.virustotal.com\/gui\/file\/(cd){32}>$/, l.join('\n'));
      assert.deepEqual(await run('%gh some/lab', ID.user, null, 'c1', { virustotalKey: 'vk' }), ['deleted']); // not a mod
      replied(await run('%gh some/lab2', ID.mod, null, 'c1', {}), /No VirusTotal API key/);
      replied(await run('%gh check', ID.mod, null, 'c1', { virustotalKey: 'vk' }), /Usage: `%gh check/);
      const say = async (r, repo) => { rs.scanner.run = async () => r; return (await run(`%gh check ${repo} -f`, ID.mod, null, 'c1', { virustotalKey: 'vk' }, edits))[1]; };
      assert.match(await say({ level: 'clean', skipped: 4, partial: true, files: [] }, 'q/a'), /\*\*not checked\*\*\n❌ The scan failed: none of the 4 executable\/script file\(s\) could be checked \(the VirusTotal quota ran out\)\. Try again later with `-f`\.$/);
      assert.match(await say({ level: 'clean', skipped: 0, failed: 2, files: [] }, 'q/b'), /❌ The scan failed: none of the 2 .*\(2 couldn't be downloaded from GitHub\)/);
      assert.match(await say({ level: 'clean', skipped: 0, files: [{ path: 'a.exe', sha256: 'ab'.repeat(32), malicious: 0, suspicious: 0 }] }, 'q/c'), /\*\*clean\*\*\nVirusTotal checked all 1 executable\/script file\(s\)\.\nNo engine flags any of them\.$/);
      assert.match(await say({ level: 'clean', skipped: 0, files: [] }, 'q/d'), /\*\*clean\*\*\nNo executable or script files to check\.$/);
      let n = 0;
      rs.scanner.run = async () => (n++, { level: 'clean', skipped: 0, files: [] });
      await run('%gh fresh/repo', ID.mod, null, 'c1', { virustotalKey: 'vk' }, edits);
      await run('%gh fresh/repo', ID.mod, null, 'c1', { virustotalKey: 'vk' }, edits); // cached
      assert.equal(n, 1);
      const f = await run('%gh fresh/repo --force', ID.mod, null, 'c1', { virustotalKey: 'vk' }, edits);
      assert.equal(n, 2); assert.match(f[1], /fresh\/repo>\*\*: \*\*clean/, f.join('\n'));
      await run('%gh -f fresh/repo', ID.mod, null, 'c1', { virustotalKey: 'vk' }, edits);
      assert.equal(n, 3);
      // After a day: checked on GitHub, and only scanned again if its latest push or release changed (or after 7 days).
      const v0 = rs.scanner.version;
      let ver = { pushed: 'p1', release: 'v1' }, checks = 0;
      rs.scanner.version = async () => (checks++, ver);
      rs.scanner.run = async () => (n++, { level: 'clean', skipped: 0, files: [], stats: { pushed: 'p1', release: 'v1' } });
      try {
        await run('%gh -f same/repo', ID.mod, null, 'c1', { virustotalKey: 'vk' }, edits); n = 0;
        const age = (ms) => { const h = rs.cache.get('same/repo'); h.at -= ms; h.checked -= ms; };
        age(25 * 3600e3);
        await run('%gh same/repo', ID.mod, null, 'c1', { virustotalKey: 'vk' }, edits);
        assert.deepEqual([n, checks], [0, 1]); // unchanged: kept
        await run('%gh same/repo', ID.mod, null, 'c1', { virustotalKey: 'vk' }, edits);
        assert.deepEqual([n, checks], [0, 1]); // just checked: not again for a day
        age(25 * 3600e3); ver = { pushed: 'p2', release: 'v1' };
        await run('%gh same/repo', ID.mod, null, 'c1', { virustotalKey: 'vk' }, edits);
        assert.deepEqual([n, checks], [1, 2]); // pushed to: scanned again
        age(8 * 24 * 3600e3);
        await run('%gh same/repo', ID.mod, null, 'c1', { virustotalKey: 'vk' }, edits);
        assert.deepEqual([n, checks], [2, 2]); // over a week old: scanned again without asking
      } finally { rs.scanner.version = v0; }
    } finally { rs.scanner.run = run0; }
  }],
  ['%gh whitelist: toggles a repo; the repo scan skips it here only; %gh check says so', async () => {
    const rs = await import('./reposcan.js');
    const run0 = rs.scanner.run, scanned = [];
    rs.scanner.run = async (repo) => (scanned.push(repo), { level: 'malicious', files: [{ path: 'a.exe', sha256: 'ab'.repeat(32), malicious: 40, suspicious: 0 }], skipped: 0 });
    try {
      assert.deepEqual(await run('%gh whitelist x/y', ID.user), ['deleted']); // not a mod
      replied(await run('%gh whitelist', ID.mod), /No whitelisted repos/);
      replied(await run('%gh whitelist https://github.com/Wl/Repo', ID.mod), /Whitelisted <https:\/\/github.com\/wl\/repo>/);
      replied(await run('%gh whitelist', ID.mod), /wl\/repo/);
      assert.deepEqual(rs.whitelist[guild.id], ['wl/repo']);
      const msg = (g) => ({ content: 'get github.com/wl/repo', author: { id: ID.user, bot: false }, guild: g, member: members[ID.user], channelId: 'c1',
        client: { user: { id: ID.bot }, channels: { send: async () => {} } }, delete: async () => scanned.push('deleted') });
      await rs.checkRepos(msg(guild), { repoScan: true, virustotalKey: 'vk' });
      assert.deepEqual(scanned, []); // whitelisted here
      const edits = { send: async (t) => (log.push(`send: ${t}`), { edit: async (o) => log.push(`edit: ${o.content}`) }) };
      assert.match((await run('%gh check wl/repo -f', ID.mod, null, 'c1', { virustotalKey: 'vk' }, edits))[1], /Whitelisted here/);
      replied(await run('%ghw wl/repo', ID.mod), /Removed/);
      assert.equal(rs.whitelist[guild.id], undefined);
      assert(JSON.parse(readFileSync(process.env.ONYX_REPOSCAN_FILE))._whitelist); // saved
    } finally { rs.scanner.run = run0; }
  }],
  ['repo scan: GitHub files and latest release go to VirusTotal; executables first, known files looked up, new ones uploaded', async () => {
    const rs = await import('./reposcan.js');
    const { createHash } = await import('node:crypto');
    const sha = (t) => createHash('sha256').update(t).digest('hex');
    const calls = [];
    const json = (o, status = 200) => ({ ok: status < 400, status, json: async () => o, text: async () => JSON.stringify(o) });
    const files = { 'https://raw.githubusercontent.com/o/r/main/src/run.bat': 'echo hi', 'https://raw.githubusercontent.com/o/r/main/app%20x.js': 'x()', 'https://dl/Loader.exe': 'MZ evil' };
    const fake = async (url, init = {}) => {
      calls.push(`${init.method ?? 'GET'} ${url}${init.headers?.['x-apikey'] ? ` key=${init.headers['x-apikey']}` : ''}${init.headers?.authorization ? ' gh-token' : ''}`);
      if (url === 'https://api.github.com/repos/o/r') return json({ default_branch: 'main' });
      if (url.endsWith('/git/trees/main?recursive=1')) return json({ tree: [{ type: 'blob', path: 'README.md', size: 9 }, { type: 'blob', path: 'app x.js', size: 3 }, { type: 'blob', path: 'src/run.bat', size: 7 }, { type: 'blob', path: 'big.exe', size: 2e8 }, { type: 'tree', path: 'src' }] });
      if (url.endsWith('/releases/latest')) return json({ tag_name: 'v1', assets: [{ name: 'Loader.exe', size: 7, browser_download_url: 'https://dl/Loader.exe' }, { name: 'src.zip', size: 5, browser_download_url: 'https://dl/src.zip' }] });
      if (files[url]) return { ok: true, status: 200, arrayBuffer: async () => new TextEncoder().encode(files[url]).buffer };
      if (url.endsWith(`/files/${sha('MZ evil')}`)) return json({ data: { attributes: { last_analysis_stats: { malicious: 30, suspicious: 1 } } } });
      if (url.endsWith(`/files/${sha('echo hi')}`)) return json({ data: { attributes: { last_analysis_stats: { malicious: 0, suspicious: 0 } } } });
      if (url.includes('/files/')) return json({ error: { code: 'NotFoundError' } }, 404);
      if (url === 'https://www.virustotal.com/api/v3/files' && init.method === 'POST') return json({ data: { id: 'an1' } });
      if (url.endsWith('/analyses/an1')) return json({ data: { attributes: { status: calls.filter((c) => c.includes('an1')).length > 1 ? 'completed' : 'queued', stats: { malicious: 2, suspicious: 0 } } } });
      throw new Error(`unexpected ${url}`);
    };
    const [f0, g0] = [rs.scanner.fetch, rs.scanner.gap];
    Object.assign(rs.scanner, { fetch: fake, gap: 0, poll: 0 });
    try {
      const r = await rs.scanner.run('o/r', { githubToken: 'tok', virustotalKey: 'vk' });
      assert.equal(r.level, 'malicious');
      assert.deepEqual(r.files.map((f) => [f.path, f.malicious]), [['release v1: Loader.exe', 30], ['app x.js', 2], ['src/run.bat', 0]]);
      assert.equal(r.skipped, 1); // big.exe: over 100 MB
      assert.equal(r.files[0].sha256, sha('MZ evil'));
      const order = calls.filter((c) => c.startsWith('GET https://dl') || c.includes('raw.githubusercontent'));
      assert.deepEqual(order, ['GET https://dl/Loader.exe', 'GET https://raw.githubusercontent.com/o/r/main/src/run.bat', 'GET https://raw.githubusercontent.com/o/r/main/app%20x.js']); // exe, Windows script, other script; zip/README not fetched
      assert(calls.filter((c) => c.includes('virustotal')).every((c) => c.endsWith('key=vk')), calls);
      assert(calls.includes('GET https://api.github.com/repos/o/r gh-token') && !calls.some((c) => c.includes('dl/') && c.includes('gh-token')), calls); // token only to the API
      assert.equal(calls.filter((c) => c.startsWith('POST')).length, 1); // only the unknown file uploaded
      const Q = rs.quota('vk'), used = Q.dayUsed;
      assert.equal(calls.filter((c) => c.includes('virustotal')).length, used); // every VirusTotal call counted
      assert(Object.values(JSON.parse(readFileSync(process.env.ONYX_REPOSCAN_FILE))._quota).some((q) => q.dayUsed === used) && !readFileSync(process.env.ONYX_REPOSCAN_FILE, 'utf8').includes('"vk"')); // kept across restarts
      calls.length = 0; // the same files again: remembered, no VirusTotal calls
      assert.equal((await rs.scanner.run('o/r', { virustotalKey: 'vk' })).files.length, 3);
      assert.equal(calls.filter((c) => c.includes('virustotal')).length, 0, calls);
      rs.fileCache.clear();
      Q.dayUsed = rs.VT_DAY - 6; calls.length = 0; // room for one file (up to 6 calls); the known exe uses 1, leaving too few for the next
      const p = await rs.scanner.run('o/r', { virustotalKey: 'vk' });
      assert.deepEqual([p.files.length, p.skipped, p.partial], [1, 3, true]);
      Q.dayUsed = rs.VT_DAY;
      assert.deepEqual((await rs.scanner.run('o/r', { virustotalKey: 'vk' })).files, []); // used up: no VirusTotal calls
      Q.day = '2000-01-01'; assert.equal(rs.vtLeft('vk'), rs.VT_MONTH - Q.monthUsed < rs.VT_DAY ? rs.VT_MONTH - Q.monthUsed : rs.VT_DAY); // a new day starts at 0
      Q.monthUsed = rs.VT_MONTH; assert.equal(rs.vtLeft('vk'), 0); Q.monthUsed = 0; // the month's quota also caps it
      Q.dayUsed = rs.VT_DAY; calls.length = 0; rs.fileCache.clear(); // a second key takes over when the first is used up
      const two = await rs.scanner.run('o/r', { virustotalKey: 'vk, vk2' });
      assert.equal(two.files.length, 3);
      assert(calls.filter((c) => c.includes('virustotal')).every((c) => c.endsWith('key=vk2')), calls);
      Q.dayUsed = 0;
      Object.assign(rs.scanner, { fetch: async (u) => (u.includes('api.github.com') && !u.includes('trees') && !u.includes('releases') ? json({ default_branch: 'main' }) : json({ tree: [{ type: 'blob', path: 'README.md', size: 1 }] })) });
      assert.deepEqual(await rs.scanner.run('o/clean', { virustotalKey: 'vk' }), { level: 'clean', files: [], skipped: 0, stats: { stars: undefined, forks: undefined, created: undefined, pushed: undefined, release: null, desc: '' } }); // nothing to check
    } finally { Object.assign(rs.scanner, { fetch: f0, gap: g0, poll: 60e3 }); }
  }],
  ['catch-up: repo links in messages missed while offline are scanned too', async () => {
    const { catchUp } = await import('./bot.js');
    const rs = await import('./reposcan.js');
    const run0 = rs.scanner.run;
    rs.scanner.run = async () => ({ level: 'malicious', files: [{ path: 'a.exe', sha256: 'cd'.repeat(32), malicious: 20, suspicious: 0 }], skipped: 0 });
    const m = { id: '900000000000000011', content: 'free mod https://github.com/offline/badrepo', guild, channelId: 'c1', author: { id: ID.repeat, bot: false }, member: members[ID.repeat],
      client: { user: { id: ID.bot }, channels: { send: async () => {} } }, delete: async () => log.push('deleted 900000000000000011') };
    const g = { ...guild, channels: new Map([['c1', { isTextBased: () => true, messages: { fetch: async () => new Map([[m.id, m]]) } }]]) };
    try {
      log = [];
      assert.equal(await catchUp({ guilds: new Map([[guild.id, g]]) }, { [guild.id]: { repoScan: true, virustotalKey: 'vk' } }, '900000000000000010'), 1);
      assert(log.includes('deleted 900000000000000011'), log);
      assert(log.some((x) => x.startsWith('timeout repeat 86400000ms (Repo scan: Malicious GitHub repo (github.com/offline/badrepo')), log);
    } finally { rs.scanner.run = run0; }
  }],
  ['anti-nuke: too many bans/kicks or deletions strips moderation roles and alerts; Onyx commands count for the mod; owner exempt', async () => {
    const wd = await import('./watchdog.js');
    wd.resetCounts(); wd.LIMITS.remove = 5; // other tests ban plenty: the limit is off outside this test
    try {
    const role = (id, name, position, perm) => [id, { id, name, position, permissions: bits(perm) }];
    const roles = new Map([role('r-adm', 'Admin', 5, P.BanMembers | P.KickMembers), role('r-mod', 'Mods', 3, P.ModerateMembers), role('r-vip', 'VIP', 4, 0n), role('r-top', 'Host', 20, P.ManageGuild), role('r-bot', 'Bots', 10, P.Administrator)]);
    const ms = new Map();
    const mk = (id, roleIds) => { const m = { id, user: { createDM: async () => ({ send: async (t) => log.push(`dm ${id}: ${t}`) }) }, roles: { roleIds }, edit: async (o) => { log.push(`roles ${id} ${o.roles.join(',')}`); m.roles.roleIds = o.roles; } }; ms.set(id, m); return m; };
    const me = mk('bot', ['r-bot']);
    const g = { id: 'g-wd', ownerId: 'owner', roles, members: { me, resolve: async (id) => ms.get(id) ?? Promise.reject(new Error('unknown')) } };
    mk('owner', ['r-adm']); mk('bad', ['r-adm', 'r-mod', 'r-vip', 'r-top']); mk('ok', ['r-mod']); mk('dele', ['r-adm']);
    const sent = [], client = { user: { id: 'bot' }, channels: { send: async (ch, t) => (sent.push(t), log.push(`send ${ch}: ${t.content ?? t}`)) } };
    log = [];
    for (let i = 0; i < 5; i++) await wd.noteAction(g, 'bad', 'remove', client, { nukeAlert: 'c-alert' });
    for (let i = 0; i < 9; i++) await wd.noteAction(g, 'owner', 'remove', client, {});
    for (let i = 0; i < 9; i++) await wd.noteAction(g, 'bot', 'remove', client, {});
    assert.deepEqual(log, []); // at the limit; owner and Onyx never counted
    await wd.noteAction(g, 'bad', 'remove', client, { nukeAlert: 'c-alert' });
    assert.deepEqual(log[0], 'roles bad r-vip,r-top', JSON.stringify(log)); // moderation roles below Onyx's removed; VIP kept; Host is above Onyx
    assert.match(log[1], /^send c-alert: 🚨 \*\*Anti-nuke:\*\* <@bad> banned or kicked 6 members in 10 minutes\. I removed their roles: \*\*Admin\*\*, \*\*Mods\*\*\. .*Roles above mine I can't touch: \*\*Host\*\*\. Check the audit log\. <@owner>$/);
    assert.deepEqual(sent.at(-1).allowedMentions, { users: ['owner'] });
    log = []; await wd.noteAction(g, 'bad', 'remove', client, { nukeAlert: 'c-alert' });
    assert.deepEqual(log, []); // one alert per burst
    mk('pinged', ['r-mod']);
    for (let i = 0; i < 6; i++) await wd.noteAction(g, 'pinged', 'remove', client, { nukeAlert: 'c-alert', nukePing: '500000000000000001' }); // a role to mention: it, not the owner
    assert.match(log.at(-1), /^send c-alert: <@&500000000000000001> 🚨 \*\*Anti-nuke:\*\* <@pinged> .*Check the audit log\.$/);
    assert.deepEqual(sent.at(-1).allowedMentions, { roles: ['500000000000000001'] });
    log = [];
    await wd.noteAction(g, 'dele', 'channel', client, {}); await wd.noteAction(g, 'dele', 'channel', client, {});
    assert.deepEqual(log, []);
    await wd.noteAction(g, 'dele', 'channel', client, {});
    assert.deepEqual(log[0], 'roles dele ');
    assert.match(log[1], /^dm owner: 🚨 .*<@dele> deleted 3 channels/); // no alert channel: DM the owner
    log = []; await wd.noteAction(g, 'ok', 'prune', client, {});
    assert.match(log[0], /^roles ok $/); // any prune trips it
    assert.equal(wd.AUDIT_KINDS[22], 'remove');
    // through Onyx's %b: counted for the mod who typed it
    const all = [];
    for (let i = 0; i < 6; i++) { await run(`%b ${ID.user} spam`, ID.mod, null, "c1"); await new Promise((r) => setImmediate(r)); all.push(...log); }
    assert.equal(all.filter((x) => x.startsWith('ban ')).length, 6, JSON.stringify(all));
    assert(all.some((x) => /^dm owner: 🚨 \*\*Anti-nuke:\*\* <@100000000000000002> banned or kicked 6 members/.test(x)), JSON.stringify(all));
    } finally { wd.resetCounts(); wd.LIMITS.remove = Infinity; }
  }],
  ['%s / %slowmode: sets, shows and clears slowmode here or in a #channel; %s! everywhere @everyone sees; %u undoes', async () => {
    const slow = (ch) => Object.assign(ch, { rateLimitPerUser: ch.rateLimitPerUser ?? 0, edit: async (o) => { log.push(`slow ${ch.name} ${o.rateLimitPerUser}`); ch.rateLimitPerUser = o.rateLimitPerUser; } });
    const c1 = slow(guild.channels.get('c1'));
    const hidden = slow({ id: '500000000000000009', name: 'staff', isTextBased: () => true, permissionOverwrites: ows([{ id: guild.id, type: 0, allow: '0', deny: String(P.ViewChannel) }]) });
    const open2 = slow({ id: '500000000000000010', name: 'memes', isTextBased: () => true, permissionOverwrites: ows([{ id: guild.id, type: 0, allow: String(P.ViewChannel), deny: '0' }]) });
    guild.channels.set(hidden.id, hidden); guild.channels.set(open2.id, open2);
    try {
      assert.deepEqual(await run('%s 10s', ID.mod, null, 'c1'), ['slow general 10', 'deleted', 'send: 🐢 Slowmode **10s** in <#c1>.']);
      replied(await run('%slowmode', ID.mod, null, 'c1'), /Slowmode in <#c1> is \*\*10s\*\*/);
      assert.deepEqual(await run(`%s <#${open2.id}> 1m30s`, ID.mod, null, 'c1'), ['slow memes 90', 'deleted', `send: 🐢 Slowmode **1m30s** in <#${open2.id}>.`]); // either order
      assert.deepEqual(await run('%s off', ID.mod, null, 'c1'), ['slow general 0', 'deleted', 'send: 🐇 Slowmode off in <#c1>.']);
      replied(await run('%s 7h', ID.mod, null, 'c1'), /up to 6h/);
      replied(await run('%s soon', ID.mod, null, 'c1'), /Usage: `%s <length\|off> \[#channel\]`/);
      assert.deepEqual(await run('%s 5s', ID.user, null, 'c1'), ['deleted']); // needs Manage Channels
      let l = await run('%s! 30s', ID.mod, null, 'c1');
      assert.deepEqual(l.filter((x) => x.startsWith('slow')).sort(), ['slow general 30', 'slow memes 30']); // not the hidden staff channel
      assert.equal(l.at(-1), 'send: 🐢 Slowmode **30s** in 2 channel(s) everyone can see.');
      assert.equal(hidden.rateLimitPerUser, 0);
      l = await run('%slowmode all 30s', ID.mod, null, 'c1'); // = %s!, and nothing to change now
      replied(l, /Slowmode \*\*30s\*\* in 0 channel\(s\) everyone can see \(2 already were\)/);
      open2.rateLimitPerUser = 5; // someone changes one by hand
      l = await run('%u', ID.mod, null, 'c1'); // undoes the %s! (the second, unchanged one recorded nothing)
      assert.deepEqual(l.filter((x) => x.startsWith('slow')), ['slow general 0']);
      assert.match(l.at(-1), /Put the slowmode back in 1 channel\(s\)\. 1 left alone/);
      assert.equal(open2.rateLimitPerUser, 5); // left as it was changed
      assert.deepEqual((await run('%s10s', ID.mod, null, 'c1')).slice(0, 1), ['slow general 10']); // glued
    } finally { guild.channels.delete(hidden.id); guild.channels.delete(open2.id); delete c1.edit; delete c1.rateLimitPerUser; }
  }],
  ['join to create: if the move is refused (e.g. owner), DMs a link and keeps the channel', async () => {
    log = [];
    const hub = '400000000000000001';
    const vguild = {
      channels: new Map(),
      members: { resolve: async () => ({
        user: { username: 'owner', createDM: async () => ({ send: async (t) => log.push(`dm ${t}`) }) },
        move: async () => { throw new Error('Missing permissions'); },
      }) },
      createChannel: async () => ({ id: 'tmp2' }),
    };
    const client = { user: { id: ID.bot }, guilds: new Map([['g1', vguild]]), rest: { patch: async () => {} }, channels: { fetch: async (id) => ({ delete: async () => log.push(`delete ${id}`) }) } };
    await voice.onVoiceState(client, { guild_id: 'g1', user_id: ID.owner, connection_id: 'c', channel_id: hub }, voice.parseHubs(hub));
    assert.deepEqual(log, ['dm 🔊 Your voice channel is ready, join it here: https://web.fluxer.app/channels/g1/tmp2']);
    assert.equal(JSON.parse(readFileSync(process.env.ONYX_VOICE_FILE)).tmp2.private, true);
  }],
];

let failed = 0;
try {
  for (const [name, fn] of cases) {
    try { await fn(); console.log(`✓ ${name}`); } catch (e) { failed++; console.log(`✗ ${name}\n  ${e.message}`); }
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}
console.log(failed ? `${failed} failed` : 'smoke ok');
process.exitCode = failed ? 1 : 0;
