// Message purging: %p / %p! (%purge / %purge!) and the kick cleanup. Wipes messages in place (Fluxer's bulk delete has no age limit),
// rather than cloning channels, so channel IDs, links, permissions, webhooks and tickets survive.
import { PermissionFlags, parseUserMention } from '@fluxerjs/core';

/**
 * Delete messages in one channel, newest first: up to `limit`, optionally only `userId`'s, only newer than `since`,
 * only older than message `before`, only those `match` accepts. Returns how many were deleted. Throws on API errors (e.g. no access).
 */
export async function purgeChannel(ch, { userId, limit = Infinity, since = 0, before, match } = {}) {
  let count = 0;
  while (count < limit) {
    const batch = [...(await ch.messages.fetch({ limit: 100, before })).values()];
    const ids = batch.filter((m) => (!userId || m.author.id === userId) && m.createdAt.getTime() >= since && (!match || match(m)))
      .slice(0, limit - count).map((m) => m.id);
    if (ids.length) count += (await ch.bulkDelete(ids)).length;
    // Stop at the last page, or once a page reaches back past the window.
    if (batch.length < 100 || batch.some((m) => m.createdAt.getTime() < since)) break;
    before = batch.reduce((a, m) => (m.createdAt < a.createdAt ? m : a)).id;
  }
  return count;
}

// Where each user posted recently ("guild:user" -> Map(channelId -> last time)), so a kick's cleanup only touches those
// channels instead of fetching from every channel (~40 API calls per kick, enough to get the bot rate-limited).
const posted = new Map();
export const tracking = { since: Date.now() }; // when tracking started (tests move it back)
/** Call for every message the bot sees. */
export function notePost(guildId, userId, channelId) {
  const k = `${guildId}:${userId}`;
  const m = posted.get(k) ?? new Map();
  m.set(channelId, Date.now());
  posted.set(k, m);
}
setInterval(() => { // forget anything older than a kick's purge window
  for (const [k, m] of posted) { for (const [c, t] of m) if (Date.now() - t > 2 * 3600e3) m.delete(c); if (!m.size) posted.delete(k); }
}, 10 * 60e3).unref();

/** Delete `userId`'s messages from the last `ms` in every text channel the bot can read; returns the count. */
export async function purge(guild, userId, ms) {
  // Seen since before the window opened: only the channels they posted in (none: nothing to fetch). Otherwise all.
  const only = Date.now() - tracking.since >= ms ? posted.get(`${guild.id}:${userId}`) ?? new Map() : null;
  let count = 0;
  for (const ch of guild.channels.values()) {
    if (!ch.isTextBased() || (only && !(only.get(ch.id) >= Date.now() - ms))) continue;
    count += await purgeChannel(ch, { userId, since: Date.now() - ms })
      .catch((err) => (console.error(`purge #${ch.name}: ${err.message}`), 0)); // e.g. no access; keep going
  }
  return count;
}

/** Can members with only @everyone + `roleId` (blank = just @everyone) see `ch` (or have all of `perm` there)? Roles + channel overwrites. */
export function visibleTo(guild, ch, roleId, perm = PermissionFlags.ViewChannel) {
  const role = (id) => guild.roles.get(id)?.permissions.bitfield ?? 0n;
  let perms = role(guild.id) | (roleId ? role(roleId) : 0n);
  if (perms & PermissionFlags.Administrator) return true;
  const ow = new Map((ch.permissionOverwrites?.toJSON?.() ?? []).map((o) => [o.id, o]));
  for (const id of [guild.id, roleId]) {
    const o = id && ow.get(id);
    if (o) perms = (perms & ~BigInt(o.deny)) | BigInt(o.allow);
  }
  return (perms & perm) === perm;
}

// What a purge can be limited to, besides "some text" in quotes.
const FILTERS = {
  files: (m) => m.attachments?.size > 0,
  links: (m) => /https?:\/\//i.test(m.content ?? '') || m.embeds?.length > 0,
};
/**
 * %p <count> [@user] [#channel|all]   (or reply to a user instead of @user)
 * %p! [@user] [#channel|all]          (everything; "all" also needs "confirm")
 * Either can end with a filter: files, links or "some text".
 * Returns the text to report.
 */
export async function purgeCommand(message, name, args, replied, PREFIX, { purgeRole } = {}) {
  const wipe = name === 'p!';
  let count = null, userId = null, where = null, confirm = false;
  let match = null, only = '';
  const text = args.join(' ').match(/"([^"]+)"/);
  if (text) {
    const t = text[1].toLowerCase();
    match = (m) => (m.content ?? '').toLowerCase().includes(t);
    only = ` containing "${text[1]}"`;
    args = args.join(' ').replace(text[0], ' ').split(/\s+/).filter(Boolean);
  }
  for (const a of args) {
    const filter = Object.hasOwn(FILTERS, a.toLowerCase()) && a.toLowerCase();
    if (filter && match) return { error: '❌ Use one filter at a time: `files`, `links` or `"some text"`.' };
    if (filter) { match = FILTERS[filter]; only = ` with ${filter}`; continue; }
    const ch = a.match(/^<#(\d+)>$/);
    if (ch) where = ch[1];
    else if (a.toLowerCase() === 'all') where = 'all';
    else if (a.toLowerCase() === 'confirm') confirm = true;
    else if (/^\d{1,4}$/.test(a)) count = Number(a);
    else if (parseUserMention(a)) userId = parseUserMention(a);
    else return { error: `❌ I don't understand \`${a}\`.` };
  }
  userId ??= replied?.author?.id ?? null;
  const usage = wipe ? `${PREFIX}p! [@user] [#channel|all] [files|links|"text"]` : `${PREFIX}p <1-1000> [@user] [#channel|all] [files|links|"text"]`;
  if (!wipe && !(count >= 1 && count <= 1000)) return { error: `Usage: \`${usage}\` (or reply to a user to delete only theirs).` };

  const guild = message.guild;
  const channels = where === 'all'
    ? [...guild.channels.values()].filter((c) => c.isTextBased() && visibleTo(guild, c, purgeRole?.trim(), PermissionFlags.ViewChannel | PermissionFlags.SendMessages)) // read-only channels are kept
    : [guild.channels.get(where ?? message.channelId)].filter(Boolean);
  if (!channels.length) return { error: where === 'all' ? '❌ No channels match.' : "❌ I can't find that channel." };
  if (wipe && where === 'all' && !confirm) {
    return { error: `⚠️ This deletes ${userId ? `every message from <@${userId}>` : 'EVERY message'}${only} in ${channels.length} channel(s). Run \`${PREFIX}p! ${userId ? `<@${userId}> ` : ''}${text?.[0] ?? only.replace(' with ', '')}${only ? ' ' : ''}all confirm\` to go ahead.` };
  }

  let deleted = 0, failed = 0;
  for (const ch of channels) {
    try {
      deleted += await purgeChannel(ch, { userId, match, limit: wipe ? Infinity : count, before: ch.id === message.channelId ? message.id : undefined });
    } catch (err) {
      failed++;
      console.error(`purge #${ch.name}: ${err.message}`);
    }
  }
  const scope = channels.length === 1 ? `<#${channels[0].id}>` : `${channels.length} channels`;
  return { text: `🧹 Deleted ${deleted} message(s)${userId ? ` from <@${userId}>` : ''}${only} in ${scope}.${failed ? ` Couldn't access ${failed} channel(s).` : ''}` };
}
