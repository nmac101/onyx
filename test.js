import assert from 'node:assert';
import { parseArgs, parseDuration } from './bot.js';
const id = '123456789012345678';
assert.equal(parseDuration('1d'), 86400e3);
assert.equal(parseDuration('1h30m'), 5400e3);
assert.equal(parseDuration('spam'), null);
assert.deepEqual(parseArgs([id, 'being', 'rude'], null, false), { targetId: id, duration: null, reason: 'being rude' });
assert.deepEqual(parseArgs(['being', 'rude'], id, false), { targetId: id, duration: null, reason: 'being rude' });
assert.deepEqual(parseArgs([`<@${id}>`, '1d', 'spam'], null, true), { targetId: id, duration: 86400e3, reason: 'spam' });
assert.deepEqual(parseArgs(['1d', 'spam'], id, true), { targetId: id, duration: 86400e3, reason: 'spam' });
assert.equal(parseArgs(['spam'], null, false).targetId, null);
assert.equal(parseArgs([], id, false).reason, 'No reason provided');
console.log('ok');
import { parseMessageRef } from './bot.js';
assert.deepEqual(parseMessageRef('https://fluxer.app/channels/111111111111111111/222222222222222222/333333333333333333'), { channel: '222222222222222222', message: '333333333333333333' });
assert.deepEqual(parseMessageRef('333333333333333333', ' 222222222222222222 '), { channel: '222222222222222222', message: '333333333333333333' });
assert.equal(parseMessageRef('nope', '').message, undefined);
console.log('ok refs');
import { nameTracker } from './automod.js';
{ // the library's old member shares the already-patched User: an account name change must still count
  const user = { username: 'alice', globalName: 'Alice' }, guild = { id: 'g', members: new Map() };
  const m = { id: '1', guild, user, nick: null };
  guild.members.set('1', m);
  const changed = nameTracker();
  assert.equal(changed({ ...m }, m), false); // first sight: same as old
  user.globalName = 'Pornhub fan';
  assert.equal(changed({ ...m }, m), true); // old.user is the same object, so only the tracker sees it
  assert.equal(changed({ ...m }, m), false); // a role change afterwards
  m.nick = 'bob';
  assert.equal(changed({ ...m, nick: null }, m), true);
  const other = { id: '2', guild, user: { username: 'carl' }, nick: null };
  guild.members.set('2', other);
  assert.equal(nameTracker()(null, other), true); // unknown member, no old: check
}
console.log('ok names');
import { cookies, finishLogin, seal, setCookie, startLogin, unseal, userIds } from './auth.js';
{ // web UI login: signed cookies, PKCE login URL, the callback
  const now = 1e12, s = seal('k', { uid: '1', exp: now + 1000 });
  assert.equal(unseal('k', s, now).uid, '1');
  assert.equal(unseal('other', s, now), null); // another secret
  assert.equal(unseal('k', s, now + 1000), null); // expired
  const [p, m] = s.split('.'), forged = Buffer.from(JSON.stringify({ uid: '2', exp: now + 1000 })).toString('base64url');
  assert.equal(unseal('k', `${forged}.${m}`, now), null); // payload swapped
  for (const bad of [undefined, '', 'x', `${p}.${m}.x`, `${p}.`, '.']) assert.equal(unseal('k', bad, now), null);
  assert.deepEqual(cookies({ headers: { cookie: 'a=1; onyx_session=x.y; bad=%E0%A4%A' } }), { a: '1', onyx_session: 'x.y' });
  assert.equal(setCookie('n', 'v', 60e3, true), 'n=v; Path=/; HttpOnly; SameSite=Lax; Max-Age=60; Secure');
  assert.deepEqual(userIds('123456789012345678, x\n223456789012345678 123456789012345678 42'), ['123456789012345678', '223456789012345678']);
  const login = { clientId: '1574746171493064704', clientSecret: 'shh', redirectUri: 'https://onyx.example/callback' };
  const { url, pending } = startLogin('k', login);
  const q = new URL(url).searchParams, st = unseal('k', pending);
  assert.equal(new URL(url).origin + new URL(url).pathname, 'https://api.fluxer.app/v1/oauth2/authorize');
  assert.deepEqual([q.get('client_id'), q.get('redirect_uri'), q.get('scope'), q.get('response_type'), q.get('code_challenge_method'), q.get('state')], [login.clientId, login.redirectUri, 'identify', 'code', 'S256', st.state]);
  const { createHash } = await import('node:crypto');
  assert.equal(q.get('code_challenge'), createHash('sha256').update(st.verifier).digest('base64url'));
  const calls = [], fluxer = (tokenOk = true) => async (u, o) => {
    calls.push([u, o?.body ? Object.fromEntries(o.body) : o?.headers]);
    if (u.endsWith('/oauth2/token')) return { ok: tokenOk, status: tokenOk ? 200 : 400, json: async () => (tokenOk ? { access_token: 'at' } : { error: 'invalid_client' }) };
    if (u.endsWith('/oauth2/userinfo')) return { json: async () => ({ id: '1517520578032967680', username: 'nmac101' }) };
    return { ok: true };
  };
  const cb = (state, extra = '') => new URLSearchParams(`code=c1&state=${state}${extra}`);
  assert.deepEqual(await finishLogin('k', pending, cb(st.state), login, fluxer()), { id: '1517520578032967680', name: 'nmac101' });
  assert.deepEqual(calls[0], ['https://api.fluxer.app/v1/oauth2/token', { grant_type: 'authorization_code', code: 'c1', redirect_uri: login.redirectUri, code_verifier: st.verifier, client_id: login.clientId, client_secret: 'shh' }]);
  assert.deepEqual(calls[1], ['https://api.fluxer.app/v1/oauth2/userinfo', { Authorization: 'Bearer at' }]);
  assert.equal(calls[2][0], 'https://api.fluxer.app/v1/oauth2/token/revoke'); // never kept
  await assert.rejects(finishLogin('k', pending, cb('wrong'), login, fluxer()), /expired or was started somewhere else/); // state from another attempt
  await assert.rejects(finishLogin('k', undefined, cb(st.state), login, fluxer()), /expired/); // no login cookie
  await assert.rejects(finishLogin('k', pending, cb(st.state, '&error=access_denied'), login, fluxer()), /did not log you in \(access_denied\)/);
  await assert.rejects(finishLogin('k', pending, cb(st.state), login, fluxer(false)), /refused the login \(invalid_client\)/);
  console.log('ok auth');
}
import { parseKeep, pickDeletions } from './invites.js';
{ // invite cleanup: least-used first, oldest on a tie, kept ones never
  assert.deepEqual(parseKeep('https://fluxer.gg/MuJHg9H3\nfluxer.com/invite/Ab1/ , xyz'), ['MuJHg9H3', 'Ab1', 'xyz']);
  const inv = (code, uses, t) => ({ code, uses, createdAt: new Date(t) });
  const all = [inv('keep', 0, 1), inv('old', 1, 2), inv('new', 1, 3), inv('big', 50, 0)];
  assert.deepEqual(pickDeletions(all, ['keep'], 5), []);
  assert.deepEqual(pickDeletions(all, ['keep'], 4).map((i) => i.code), ['old']);
  assert.deepEqual(pickDeletions(all, ['keep'], 3).map((i) => i.code), ['old', 'new']);
}
console.log('ok invites');
import { replay, REPLAY } from './tickets.js';
{ // ticket replay: one webhook post per message, in the post's thread, as its author; empty ones skipped; a refused name retried unnamed
  REPLAY.gapMs = 0;
  const sent = [], made = [];
  const forum = { id: 'f', fetchWebhooks: async () => [], createWebhook: async (o) => (made.push(o.name), { id: 'w', token: 't' }),
    client: { rest: { post: async (route, { body }) => { if (body.username === 'x') throw new Error('bad name'); sent.push([route, body]); } } } };
  const msg = (content, username, extra = {}) => ({ content, author: { username, displayAvatarURL: () => `av/${username}` }, attachments: new Map(), embeds: [], ...extra });
  await replay(forum, 'th', [msg('hi', 'alice'), msg('', 'bob'), msg('', 'Onyx', { embeds: [{ type: 'rich', title: 'Ticket', fields: [] }, { type: 'link', url: 'u' }] }),
    msg('pic', 'x', { attachments: new Map([['a', { url: 'https://cdn/p.png' }]]) })]);
  assert.deepEqual(made, ['Onyx transcripts']);
  assert.equal(sent.length, 3);
  assert(sent.every(([r]) => r === '/webhooks/w/t?thread_id=th'));
  assert.deepEqual([sent[0][1].content, sent[0][1].username, sent[0][1].avatar_url], ['hi', 'alice', 'av/alice']);
  assert.deepEqual(sent[1][1].embeds, [{ title: 'Ticket', description: undefined, url: undefined, color: undefined, fields: undefined, footer: undefined, author: undefined, image: undefined, thumbnail: undefined }]);
  assert.deepEqual([sent[2][1].content, sent[2][1].username], ['pic\nhttps://cdn/p.png', undefined]);
}
console.log('ok replay');
import { extOf, isImageBytes, matchFiles, parseRule } from './automod.js';
{ // attachment rules: blocked types, an allow list (no extension fails it), renamed images
  assert.equal(extOf('a.PNG.exe'), 'exe'); assert.equal(extOf('README'), ''); assert.equal(extOf('.bashrc'), '');
  const { rule } = parseRule({ type: 'attachment', name: 'f', enabled: 'on', block: 'on', blockTypes: '.exe, *.BAT', allowTypes: 'png jpg\ntxt', fakeImages: 'on' }, 'x');
  assert.deepEqual([rule.blockTypes, rule.allowTypes, rule.fakeImages], [['exe', 'bat'], ['png', 'jpg', 'txt'], true]);
  assert(parseRule({ type: 'attachment', block: 'on' }, 'y').error);
  const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0, 0, 0, 0]), mz = new Uint8Array([0x4d, 0x5a, 0x90, 0]);
  assert(isImageBytes(png)); assert(!isImageBytes(mz));
  const read = async (u) => (u === 'real' ? png : u === 'fake' ? mz : null);
  const m = (filename, url = 'real') => matchFiles(rule, [{ filename, url }], read);
  assert.match(await m('setup.exe'), /blocked file type/);
  assert.match(await m('run.bat'), /blocked/);
  assert.match(await m('virus'), /no file extension/);
  assert.match(await m('mod.dll'), /not allowed/);
  assert.equal(await m('cat.png'), null);
  assert.match(await m('cat.png', 'fake'), /not really an image/);
  assert.equal(await m('cat.png', 'unreadable'), null); // can't read it: let through
  assert.equal(await m('notes.txt', 'fake'), null); // not an image type: bytes not checked
  const named = parseRule({ type: 'attachment', name: 'n', enabled: 'on', block: 'on', blockTypes: 'message.txt' }, 'z').rule;
  assert.deepEqual(named.blockTypes, ['message.txt']);
  assert.match(await matchFiles(named, [{ filename: 'Message.TXT' }]), /blocked file name/);
  assert.equal(await matchFiles(named, [{ filename: 'notes.txt' }]), null);
  assert(parseRule({ type: 'attachment', block: 'on', blockTypes: '../x' }, 'w').error);
}
console.log('ok attachments');
import { transcriptText } from './tickets.js';
{ // a reaction close's outcome is in the transcript
  const t = transcriptText('x', {}, [], { id: '1', name: 'mod', as: 'not planned' }, new Date(0));
  assert(t.includes('Closed by: mod (1) at 1970-01-01 00:00:00 UTC\nClosed as: not planned\nMessages: 0'), t);
  assert(!transcriptText('x', {}, [], { id: '1', name: 'mod' }, new Date(0)).includes('Closed as'));
}
console.log('ok outcome');
import { toTop } from './tickets.js';
{ // new tickets: top of the category, or right under the transcript forum when it's first
  const sent = [], ch = (id, parentId, position) => [id, { id, parentId, position }];
  const g = (list) => ({ id: 'g', channels: new Map(list), client: { rest: { patch: async (r, o) => sent.push(o.body[0]) } } });
  await toTop(g([ch('forum', 'cat', 0), ch('a', 'cat', 1), ch('new', 'cat', 5), ch('x', 'other', -1)]), 'new', 'cat', 'forum');
  await toTop(g([ch('a', 'cat', 0), ch('forum', 'cat', 1)]), 'new', 'cat', 'forum');
  await toTop(g([]), 'new', '', 'forum'); // no category: left alone
  assert.deepEqual(sent, [{ id: 'new', preceding_sibling_id: 'forum' }, { id: 'new', preceding_sibling_id: null }]);
}
console.log('ok ticket position');
import { postName } from './tickets.js';
{ // transcript post titles: the name without any status prefix (the outcome is a tag)
  const t = { newPrefix: '🟢・', answeredPrefix: '⚫・' };
  assert.deepEqual(postName(t, '⚫・bob#1'), { name: 'bob#1', title: 'bob#1' });
  assert.equal(postName(t, '‼️・bob#1').title, 'bob#1');
  assert.equal(postName(t, '\u203C・bob#1').title, 'bob#1'); // variation selector dropped by the server
  assert.equal(postName({ newPrefix: '🆕・' }, '🆕・ticket-old').title, 'ticket-old'); // an older ticket
}
console.log('ok post names');
import { ticketName } from './tickets.js';
{ // ticket names: username#discriminator where names are flexible, else Fluxer's lowercase form
  const u = { username: 'Nmac101', discriminator: '3804' }, flex = { features: ['TEXT_CHANNEL_FLEXIBLE_NAMES'] };
  assert.equal(ticketName(flex, u), 'Nmac101#3804');
  assert.equal(ticketName({ features: [] }, u), 'nmac101-3804');
  assert.equal(ticketName({}, { username: 'a.b', discriminator: '0' }), 'ab');
  assert.equal(ticketName({}, { username: '...' }), 'ticket');
}
console.log('ok ticket names');
import { outcomeTag } from './tickets.js';
{ // transcript tags: found by name, else made once; none without an outcome or when it can't be made
  const made = [], forum = { availableTags: [{ id: 's', name: 'solved' }], createTag: async (o) => { made.push(o.name); forum.availableTags.push({ id: o.name === 'Closed' ? 'c' : 'n', name: o.name }); } };
  assert.equal(await outcomeTag(forum, 'completed'), 's');
  assert.equal(await outcomeTag(forum, 'not planned'), 'n');
  assert.equal(await outcomeTag(forum, 'not planned'), 'n');
  assert.equal(await outcomeTag(forum, ''), 'c'); // no outcome: Closed
  assert.equal(await outcomeTag(forum, undefined), 'c');
  assert.deepEqual(made, ['Not planned', 'Closed']);
  assert.equal(await outcomeTag({ availableTags: [], createTag: async () => { throw new Error('no perms'); } }, 'completed'), null);
}
console.log('ok tags');
import { makeRoom } from './tickets.js';
{ // at the active thread limit: delete the forum's oldest open post (not other channels' threads) and retry
  const deleted = [], full = Object.assign(new Error('limit'), { code: 'MAX_ACTIVE_THREADS' });
  const threads = [{ id: '30', parent_id: 'f' }, { id: '5', parent_id: 'other' }, { id: '200', parent_id: 'f' }];
  const forum = { id: 'f', guildId: 'g', client: { rest: { get: async (r) => (assert.equal(r, '/guilds/g/threads/active'), { threads }), delete: async (r) => deleted.push(r) } } };
  let n = 0;
  assert.equal(await makeRoom(forum, async () => { if (n++ < 1) throw full; return 'post'; }), 'post');
  assert.deepEqual(deleted, ['/channels/30']);
  await assert.rejects(makeRoom({ ...forum, id: 'none' }, async () => { throw full; }), /limit/); // no posts of its own to delete
  await assert.rejects(makeRoom(forum, async () => { throw new Error('other'); }), /other/);
}
console.log('ok transcript room');
import { readJson, writeJson } from './store.js';
{ // atomic save; a corrupt file is moved aside instead of being read as {} and overwritten
  const { mkdtempSync, readdirSync, writeFileSync, rmSync } = await import('node:fs');
  const dir = mkdtempSync('/tmp/onyx-store-'), f = `${dir}/d.json`;
  assert.deepEqual(readJson(f), {});
  writeJson(f, { a: 1 }, 2);
  assert.deepEqual(readJson(f), { a: 1 });
  assert.deepEqual(readdirSync(dir), ['d.json']);
  writeFileSync(f, '{"a":');
  const err = console.error; console.error = () => {};
  assert.deepEqual(readJson(f), {});
  console.error = err;
  assert.ok(readdirSync(dir).some((n) => n.startsWith('d.json.corrupt-')));
  rmSync(dir, { recursive: true });
}
console.log('ok store');
import { userTag } from './notify.js';
assert.equal(userTag({ username: 'onyx', discriminator: '4917' }), 'onyx#4917');
assert.equal(userTag({ username: 'onyx', discriminator: '0' }), 'onyx');
assert.equal(userTag({ username: 'onyx' }), 'onyx');
assert.equal(userTag(undefined), undefined);
console.log('ok tags');
