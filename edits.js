// Edited messages are handled like new ones: AutoMod checks them again, and an edited command is redone.
// The bot undoes what the old version did, runs the new one and edits its replies to match.
// A command that did something that can't be undone (kick, purge, %u, %dw, %dn) is left alone when edited.
import { handle } from './bot.js';
import { undoMessage } from './undo.js';

// shortcut: replies are remembered in memory for the last MAX messages; after a restart an edit posts new replies instead.
const seen = new Map(); // message ID -> { edited: last edit handled (ms), replies: [the bot's reply messages] }
const MAX = 500;
const remember = (id, v) => { seen.delete(id); seen.set(id, v); if (seen.size > MAX) seen.delete(seen.keys().next().value); };

/** Run `fn` with message.send/reply replaced by `wrap(original, payload)`; puts them back after. */
async function withSend(message, wrap, fn) {
  const { send, reply } = message;
  message.send = (t) => wrap(send, t);
  message.reply = (t) => wrap(reply, t);
  try { await fn(); } finally { Object.assign(message, { send, reply }); }
}

/** A new message: handle it, remembering the bot's replies so an edit can change them. */
export async function handleNew(message, PREFIX, opts) {
  const replies = [];
  await withSend(message, (orig, t) => orig.call(message, t).then((r) => (r && replies.push(r), r)), () => handle(message, PREFIX, opts));
  if (replies.length) remember(message.id, { edited: null, replies });
}

/** Events.MessageUpdate. `guilds`: each community's settings. */
export async function onEdit(client, old, m, guilds) {
  if (!m.guildId) return;
  const full = m.partial ? await client.channels.fetchMessage(m.channelId, m.id).catch(() => null) : m;
  const edited = full?.editedAt?.getTime();
  if (!full || full.author?.bot || !edited) return; // not an edit, e.g. a link preview appearing
  const prev = seen.get(m.id);
  if ((prev?.edited ?? old?.editedAt?.getTime()) === edited) return; // this edit was handled already
  full.guildId ??= m.guildId; // messages fetched over REST come without it
  const guild = full.guild;
  if (!guild) return;
  const { prefix, jtc, ...opts } = guilds[guild.id] ?? {};
  if (!(await undoMessage(guild, full.id, full.author, opts))) return remember(m.id, { ...prev, replies: prev?.replies ?? [], edited });

  // Run it again, keeping what it would post; then edit the old replies into the new ones.
  const out = [];
  await withSend(full, (orig, t) => (out.push({ orig, t }), Promise.resolve(null)), () => handle(full, prefix || '%', opts));
  const before = prev?.replies ?? [], replies = [];
  for (let i = 0; i < Math.max(before.length, out.length); i++) {
    const r = before[i], o = out[i];
    if (r && o) replies.push(await r.edit(typeof o.t === 'string' ? { content: o.t } : o.t).then(() => r, () => null));
    else if (r) await r.delete().catch(() => {});
    else replies.push(await o.orig.call(full, o.t).catch(() => full.send(o.t)).catch(() => null)); // the command may be deleted: no reply then
  }
  remember(m.id, { edited, replies: replies.filter(Boolean) });
}
