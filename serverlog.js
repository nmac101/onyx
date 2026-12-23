// Server log (Settings › Moderation): deleted and edited messages, and members joining and leaving, posted in staff channels.
// Lines are batched into one message per channel every few seconds, so a raid or a purge doesn't use up the bot's rate limit.
import { userTag } from './notify.js';
import { visibleTo } from './purge.js';

const FLUSH_MS = 5000, MAX = 2000; // Fluxer's message length limit
const pending = new Map(); // log channel ID -> lines. shortcut: in memory, a restart loses the last FLUSH_MS of them
let timer = null;

function add(client, channelId, line) {
  if (!pending.has(channelId)) pending.set(channelId, []);
  pending.get(channelId).push(line.slice(0, MAX));
  timer ??= setTimeout(() => flush(client), FLUSH_MS);
}
/** Post everything waiting, as few messages as fit. */
export async function flush(client) {
  clearTimeout(timer);
  timer = null;
  const all = [...pending];
  pending.clear();
  for (const [channelId, lines] of all) {
    const posts = [];
    for (const l of lines) {
      if (posts.length && posts.at(-1).length + l.length < MAX) posts[posts.length - 1] += `\n${l}`;
      else posts.push(l);
    }
    for (const content of posts) { // pings nobody: the text is the members' own
      await client.channels.send(channelId, { content, allowedMentions: { parse: [] } }).catch((e) => console.error(`server log: ${e.message}`));
    }
  }
}

const quote = (text, max) => (text ? text.replace(/^/gm, '> ').slice(0, max) : '> *(no text: an attachment or embed)*');
const ts = (d) => `<t:${Math.floor(d / 1000)}:R>`;

/**
 * Is a message in this channel logged: only where normal members can read, so the log doesn't repeat staff channels, tickets or
 * private threads to whoever can see it.
 */
function logged(guild, channelId, opts) {
  let ch = guild?.channels.get(channelId);
  if (ch?.type === 12) return false; // private thread
  if (ch?.isThread?.()) ch = guild.channels.get(ch.parentId);
  return Boolean(ch && opts.messageLog && visibleTo(guild, ch, opts.purgeRole?.trim()));
}
/** Commands are skipped: the bot deletes them itself, and a private note (%n) must stay private. */
const isCommand = (text, opts) => Boolean(text?.startsWith(opts.prefix || '%'));

/** Events.MessageDelete. Messages the library no longer has in its cache arrive without text or author: not logged. */
export function onDelete(client, m, guilds) {
  const guild = client.guilds.get(m.guildId), opts = guilds[m.guildId] ?? {};
  if (!m.authorId || m.author?.bot || m.authorId === client.user?.id || isCommand(m.content, opts) || !logged(guild, m.channelId, opts)) return;
  add(client, opts.messageLog, `🗑️ Message by <@${m.authorId}> deleted in <#${m.channelId}>${m.createdAt ? `, sent ${ts(m.createdAt)}` : ''}:\n${quote(m.content, 1500)}`);
}
/** Events.MessageDeleteBulk (a purge, or a ban's cleanup): how many, then the texts still in the cache. */
export function onBulkDelete(client, p, guilds) {
  const guild = client.guilds.get(p.guildId), opts = guilds[p.guildId] ?? {};
  if (!logged(guild, p.channelId, opts)) return;
  add(client, opts.messageLog, `🧹 ${p.ids.length} message(s) deleted at once in <#${p.channelId}>.`);
  for (const m of p.messages) if (m.content) onDelete(client, m, guilds);
}
/** Events.MessageUpdate, only when the text changed (not e.g. a link preview appearing). */
export function onEditLog(client, old, m, guilds) {
  const guild = client.guilds.get(m.guildId ?? old?.guildId), opts = guilds[guild?.id] ?? {};
  if (!old || old.author?.bot || m.content == null || old.content === m.content || isCommand(old.content, opts) || isCommand(m.content, opts) || !logged(guild, m.channelId, opts)) return;
  add(client, opts.messageLog, `✏️ Message by <@${old.author.id}> edited in <#${m.channelId}>:\n${quote(old.content, 850)}\nNow:\n${quote(m.content, 850)}`);
}

/** Events.GuildMemberAdd / GuildMemberRemove. */
export function onMemberLog(client, member, joined, guilds) {
  const channelId = guilds[member.guild.id]?.memberLog;
  if (!channelId) return;
  const who = `<@${member.id}> (${userTag(member.user) ?? member.id})`;
  const created = Number(BigInt(member.id) >> 22n) + 1420070400000; // Fluxer snowflake epoch
  add(client, channelId, joined ? `📥 ${who} joined. Account created ${ts(created)}.`
    : `📤 ${who} left or was removed.${member.joinedAt ? ` Joined ${ts(member.joinedAt)}.` : ''}`);
}
