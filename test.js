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
