// Tickets: 🎫 on a ticket panel (anyone, even with no role) or `%to [subject]` / `%ticket open` (Moderate Members) opens a private text channel for the opener and staff;
// `%tcc [reason]` / `%tcn [reason]` in it close it as completed / not planned, DMing the opener (with the reason, if given). Plain `%tc` (`%ticket close`) is for the opener: staff must say which.
// Staff = roles with Moderate Members (Administrators see every channel anyway).
import { PermissionFlags } from '@fluxerjs/core';
import { readJson, writeJson } from './store.js';
import { parseDuration } from './bot.js';
import { userTag } from './notify.js';

// `%pin [new name]` in it (staff) moves it to the pinned tickets category and renames it.
// Settings › Tickets (defaults in TICKET_DEFAULTS; empty turns each off):
// - a new ticket's name starts with `ticketNewPrefix` (🆕・) until someone other than its opener writes in it;
// - `ticketCloseEmoji` (✅) / `ticketNotPlannedEmoji` (❌) on its first message (the bot's welcome, `closeMsg`) closes it as
//   completed / not planned, for the opener or staff;
// - it closes itself if nobody writes in it in its first `ticketSilentClose` (10m), or nobody has for `ticketIdleClose` (1d);
//   pinned ones stay unless `ticketPinnedClose`;
// - `ticketTranscriptForum` (a forum channel ID): closing first saves its messages there as a post with a transcript file,
//   then replays each message in that post through a webhook, under its author's name and avatar.
//   If that fails the ticket stays open, so nothing is lost.
// Open tickets: { channelId: { owner, guild, subject, at, lastAt, spoken, pinned, replied, newPrefix, answeredPrefix, closeMsg, closeEmoji, notPlannedEmoji } }
// (lastAt: newest message by a person; spoken: false until the first one; replied: false while it has the prefix;
// newPrefix / answeredPrefix / closeEmoji / notPlannedEmoji: the ones it was opened with. All absent on older tickets.)
export const TICKET_FILE = process.env.ONYX_TICKET_FILE ?? new URL('./tickets.json', import.meta.url);
const load = () => readJson(TICKET_FILE);
const save = (t) => writeJson(TICKET_FILE, t, 2);
// Change the file as it is now: a copy loaded before an await may be stale (another ticket opened or closed meanwhile).
const update = (fn) => { const all = load(); fn(all); save(all); };

const { ViewChannel: VIEW, SendMessages: SEND, ReadMessageHistory: HISTORY, AttachFiles: FILES } = PermissionFlags;
const ACCESS = String(VIEW | SEND | HISTORY | FILES);

/** @everyone can't see it; staff roles and the opener can. */
export function ticketOverwrites(guild, ownerId) {
  const staff = [...guild.roles.values()].filter((r) => r.id !== guild.id && r.permissions.has(PermissionFlags.ModerateMembers));
  return [
    { id: guild.id, type: 0, allow: '0', deny: String(VIEW) },
    ...staff.map((r) => ({ id: r.id, type: 0, allow: ACCESS, deny: '0' })),
    { id: ownerId, type: 1, allow: ACCESS, deny: '0' },
  ];
}

export const TICKET_EMOJI = '🎫';
export const NEW_EMOJI = '🆕'; // older tickets' prefix
export const CLOSE_EMOJI = '✅', NOT_PLANNED_EMOJI = '❌';
// Names: 🟢・ (GitHub open) whether or not staff have answered (the answered prefix is a separate setting); ‼️・ while it needs another staff member (URGENT_EMOJI by staff on its first message).
// The transcript post is named without it, and tagged with the outcome instead (OUTCOME_TAGS).
export const URGENT_EMOJI = '🚨', URGENT_PREFIX = '‼️・';
export const TICKET_DEFAULTS = { ticketNewPrefix: '🟢・', ticketAnsweredPrefix: '🟢・', ticketCloseEmoji: CLOSE_EMOJI, ticketNotPlannedEmoji: NOT_PLANNED_EMOJI, ticketSilentClose: '10m', ticketIdleClose: '1d' };
/** A community's ticket setting: the default while never saved; saved empty means off. */
export const ticketSetting = (opts, k) => opts?.[k] ?? TICKET_DEFAULTS[k];
/** A ticket duration setting in ms; 0 = off (empty, off or 0). */
export const ticketMs = (opts, k) => { const v = String(ticketSetting(opts, k)).trim(); return !v || /^(off|0)$/i.test(v) ? 0 : parseDuration(v) ?? 0; };

const TRANSCRIPT_MAX = 10000; // shortcut: messages per transcript (100 per API call); raise if tickets ever get longer
const stamp = (d) => d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
/** The transcript file's text: a header, then each message oldest first with its attachments' and embeds' gist. */
export function transcriptText(name, t, msgs, by, closedAt) {
  const who = (id) => { const u = msgs.find((m) => m.author?.id === id)?.author; return u ? `${userTag(u)} (${id})` : id; };
  const lines = msgs.map((m) => [
    `[${stamp(m.createdAt)}] ${userTag(m.author) ?? 'unknown'}${m.author?.bot ? ' [bot]' : ''}: ${m.content ?? ''}`,
    ...[...(m.attachments?.values?.() ?? [])].map((a) => `    attachment: ${a.filename ?? a.name ?? 'file'} ${a.url ?? ''}`),
    ...(m.embeds ?? []).map((e) => `    embed: ${[e.title, e.description].filter(Boolean).join(' - ')}`),
  ].join('\n'));
  return [`Ticket: #${name}`, `Subject: ${t?.subject ?? 'unknown'}`, `Opened by: ${t?.owner ? who(t.owner) : 'unknown'}${t?.at ? ` at ${stamp(new Date(t.at))}` : ''}`,
    `Closed by: ${by ? `${by.name} (${by.id})` : 'Onyx, automatically (idle)'} at ${stamp(closedAt)}`, ...(by?.as ? [`Closed as: ${by.as}`] : []), `Messages: ${msgs.length}`, '', ...lines, ''].join('\n');
}
/** A ticket channel's name without its state prefix (new, answered or needs another staff member). */
// ‼・ too: in case the server drops the emoji variation selector from the channel name.
const baseName = (t, chName) => [URGENT_PREFIX.replace('\uFE0F', ''), URGENT_PREFIX, t?.newPrefix, t?.answeredPrefix].reduce((n, p) => (p && n.startsWith(p) ? n.slice(p.length) : n), chName ?? '') || 'ticket';
/** The ticket's name without its prefix, which is also its transcript post's title: the outcome is in the post's tag. */
export function postName(t, chName) {
  const name = baseName(t, chName);
  return { name, title: name };
}
/** Post ticket channel `ch`'s messages in forum `forumId`: a post named after the ticket, with transcript.txt. Skipped if no person wrote in it. Throws if it can't. */
async function saveTranscript(channels, ch, t, forumId, by) {
  const msgs = [];
  for (let before; msgs.length < TRANSCRIPT_MAX;) {
    const batch = [...(await ch.messages.fetch({ limit: 100, ...(before && { before }) })).values()];
    msgs.push(...batch);
    if (batch.length < 100) break;
    before = batch.reduce((a, m) => (m.createdAt < a.createdAt ? m : a)).id;
  }
  if (!msgs.some((m) => !m.author?.bot)) return; // only the bot's welcome (and other bot posts): nothing worth archiving
  msgs.sort((a, b) => a.createdAt - b.createdAt);
  const forum = await channels.fetch(forumId).catch(() => null);
  if (!forum?.threads?.createPost) throw new Error('the transcript channel is gone or is not a forum');
  const { name, title } = postName(t, ch.name), now = new Date();
  const ts = (d) => `<t:${Math.floor(d.getTime() / 1000)}:f>`;
  const content = `🎫 **${name}**${t?.owner ? ` by <@${t.owner}>` : ''}: ${t?.subject ?? ''}\nOpened ${t?.at ? ts(new Date(t.at)) : 'at an unknown time'}, closed ${ts(now)} ${by ? `by <@${by.id}>${by.as ? ` as ${by.as}` : ''}` : 'automatically (idle)'}. ${msgs.length} message(s)${msgs.length >= TRANSCRIPT_MAX ? ` (only the newest ${TRANSCRIPT_MAX})` : ''}.`;
  const tag = await outcomeTag(forum, by?.as);
  const post = await makeRoom(forum, () => forum.threads.createPost({
    name: title.slice(0, 100), reason: 'Ticket closed', ...(tag && { appliedTags: [tag] }),
    message: { content: content.slice(0, 2000), files: [{ name: `${name.slice(0, 80)}.txt`, data: Buffer.from(transcriptText(name, t, msgs, by, now)) }], allowedMentions: { parse: [] } },
  }));
  // In the background: at the webhook limit (60 a minute) a long ticket takes minutes, and the ticket can go meanwhile.
  if (post?.id) replay(forum, post.id, msgs).catch((e) => console.error(`ticket replay ${name}: ${e.message}`));
}

/**
 * Run `create` (making a post in `forum`); while the server is at Fluxer's limit of 1000 active threads,
 * delete the forum's oldest open (not archived) post and try again. Archived posts don't count, so they're kept.
 */
export async function makeRoom(forum, create) {
  for (let tries = 0; ; tries++) {
    try { return await create(); } catch (e) {
      if (e.code !== 'MAX_ACTIVE_THREADS' || tries >= 5) throw e;
      const { threads = [] } = await forum.client.rest.get(`/guilds/${forum.guildId}/threads/active`);
      const oldest = threads.filter((x) => x.parent_id === forum.id).sort((a, b) => (BigInt(a.id) < BigInt(b.id) ? -1 : 1))[0];
      if (!oldest) throw e; // the active threads are all elsewhere
      await forum.client.rest.delete(`/channels/${oldest.id}`);
      console.log(`transcripts: at the active thread limit, deleted the oldest post ${oldest.name} (${oldest.id})`);
    }
  }
}

// The forum tag for how a ticket was closed (Closed: the opener's %tc or idle, no outcome), made in the transcript forum the first time it's needed.
export const OUTCOME_TAGS = { completed: { name: 'Solved', emojiName: '🟣' }, 'not planned': { name: 'Not planned', emojiName: '⚪' }, '': { name: 'Closed', emojiName: '🔴' } };
/** The ID of `forum`'s tag for outcome `as` (creating it if missing), or null if there's no tag (no Manage Channels, 20 tags already). */
export async function outcomeTag(forum, as) {
  const want = OUTCOME_TAGS[as] ?? OUTCOME_TAGS[''];
  const find = () => forum.availableTags?.find((x) => x.name.toLowerCase() === want.name.toLowerCase())?.id;
  if (!find() && forum.createTag) await forum.createTag({ ...want, reason: 'Ticket transcript outcomes' }).catch((e) => console.error(`transcript tag: ${e.message}`));
  return find() ?? null;
}

export const REPLAY = { gapMs: 1100, hook: 'Onyx transcripts' }; // gapMs: under the webhook limit, so the rate-limit gate never pauses the bot
const hooks = new Map(); // forum ID -> its webhook
const rich = (e) => ({ // the library's camelCase embed back to the API's shape; link previews are left out
  title: e.title ?? undefined, description: e.description ?? undefined, url: e.url ?? undefined, color: e.color ?? undefined,
  fields: e.fields?.length ? e.fields : undefined, footer: e.footer?.text ? { text: e.footer.text } : undefined, author: e.author?.name ? { name: e.author.name } : undefined,
  image: e.image?.url ? { url: e.image.url } : undefined, thumbnail: e.thumbnail?.url ? { url: e.thumbnail.url } : undefined,
});
/** The ticket's messages again in post `threadId`, each under its author's name and avatar, through the forum's webhook. */
export async function replay(forum, threadId, msgs) {
  let hook = hooks.get(forum.id);
  if (!hook) {
    hook = (await forum.fetchWebhooks()).find((w) => w.name === REPLAY.hook && w.token) ?? (await forum.createWebhook({ name: REPLAY.hook }));
    hooks.set(forum.id, hook);
  }
  const route = `/webhooks/${hook.id}/${hook.token}?thread_id=${threadId}`;
  let failed = 0;
  for (const m of msgs) {
    // shortcut: attachments are linked, not re-uploaded; if Fluxer drops a deleted channel's files, re-upload them instead.
    const files = [...(m.attachments?.values?.() ?? [])].map((a) => a.url).filter(Boolean);
    const embeds = (m.embeds ?? []).filter((e) => e.type === 'rich').slice(0, 10).map(rich);
    const content = [m.content, ...files].filter(Boolean).join('\n').slice(0, 4000);
    if (!content && !embeds.length) continue;
    const body = { content: content || undefined, embeds: embeds.length ? embeds : undefined,
      username: String(m.member?.displayName ?? m.author?.globalName ?? m.author?.username ?? 'unknown').slice(0, 80), avatar_url: m.author?.displayAvatarURL?.() };
    const ok = await forum.client.rest.post(route, { body, auth: false }).then(() => true, // a refused name (too short, reserved): send it unnamed
      () => forum.client.rest.post(route, { body: { ...body, username: undefined }, auth: false }).then(() => true, (e) => (console.error(`ticket replay: ${e.message}`), false)));
    if (ok) failed = 0;
    else if (++failed >= 3) throw new Error('3 messages in a row failed, stopped');
    await new Promise((r) => setTimeout(r, REPLAY.gapMs));
  }
}

/**
 * Save the transcript (if the community has a transcript forum), then delete ticket `channelId` and forget it.
 * `by`: { id, name } of who closed it, or none (idle). Throws without closing it if the transcript can't be saved.
 * DMs the opener (in `guild`) that it was closed, with `reason` if given, unless they closed it themselves or `opts.silent`.
 */
async function closeTicket(channels, channelId, tickets = load(), { opts, by, guild, reason } = {}) {
  const ch = await channels.fetch(channelId).catch(() => null);
  const forum = opts?.ticketTranscriptForum?.trim(), t = tickets[channelId];
  if (ch && forum) await saveTranscript(channels, ch, t, forum, by);
  update((all) => { delete all[channelId]; });
  await ch?.delete(); // already gone: forgotten anyway
  if (!guild || !t?.owner || t.owner === by?.id || opts?.silent) return;
  const m = await guild.members.resolve(t.owner).catch(() => null);
  const how = by ? (by.as ? ` as ${by.as}` : '') : ' automatically, as nobody wrote in it for a while';
  await m?.user.createDM().then((c) => c.send(`🎫 Your ticket in **${guild.name}** was closed${how}${reason ? `: ${reason}` : '.'}`)).catch(() => {});
}
const transcriptError = (e) => `❌ Couldn't save the transcript (${e.message}), so the ticket stays open. Check that I can see the transcript forum and create posts in it, or pick none under Settings › Tickets.`;
const canClose = (t, member) => t.owner === member.id || member.permissions.has(PermissionFlags.ModerateMembers);

const idTime = (id) => Number((BigInt(id) >> 22n) + 1420070400000n); // a message ID's timestamp
/** Close tickets nobody wrote in early enough or for too long, per their community's settings (`guilds`); run every minute. */
export async function closeIdleTickets(client, guilds = {}, now = Date.now()) {
  for (const [id, t] of Object.entries(load())) {
    const opts = guilds[t.guild], silentMs = ticketMs(opts, 'ticketSilentClose'), idleMs = ticketMs(opts, 'ticketIdleClose');
    if ((t.pinned && opts?.ticketPinnedClose !== true) || (!silentMs && !idleMs)) continue;
    let last = t.lastAt && Date.parse(t.lastAt);
    if (!last) { // an older ticket: its newest message, worked out once
      const ch = await client.channels.fetch(id).catch(() => null);
      if (!ch) continue;
      last = ch.lastMessageId ? idTime(ch.lastMessageId) : Date.parse(t.at);
      const cur = load();
      if (cur[id]) { cur[id].lastAt ??= new Date(last).toISOString(); save(cur); } // re-read: a message may have come in meanwhile
    }
    const silent = silentMs && t.spoken === false && now - Date.parse(t.at) >= silentMs;
    if (!silent && !(idleMs && now - last >= idleMs)) continue;
    await closeTicket(client.channels, id, load(), { opts, guild: client.guilds?.get(t.guild) }).catch(async (e) => {
      console.error(`ticket ${id}: ${e.message}`);
      const cur = load();
      if (!cur[id] || cur[id].transcriptError) return; // say so once, not every minute
      cur[id].transcriptError = true;
      save(cur);
      await client.channels.send(id, transcriptError(e)).catch(() => {});
    });
  }
}

/** A message by a person in a ticket: notes the time; the first one from anyone but its opener swaps the new-ticket prefix for the answered one. */
export async function noteTicketReply(message) {
  const tickets = load(), t = tickets[message.channelId];
  if (!t) return;
  t.lastAt = new Date().toISOString();
  if (t.spoken === false) t.spoken = true;
  const answered = t.replied === false && message.author.id !== t.owner;
  if (answered) t.replied = true;
  // Needs another staff member: ‼️ until someone writes who hadn't written in it before it was marked (nor marked it), nor the opener; then the answered prefix.
  const higher = t.urgent && message.author.id !== t.owner && !t.urgent.seen?.includes(message.author.id);
  if (higher) delete t.urgent;
  save(tickets);
  if (higher) {
    const ch = await message.client.channels.fetch(message.channelId).catch(() => null);
    if (ch?.name) await ch.edit({ name: (t.answeredPrefix ?? '') + baseName(t, ch.name), reason: 'Ticket answered by another staff member' }).catch((e) => console.error(e));
    return;
  }
  if (!answered || t.urgent) return;
  const ch = await message.client.channels.fetch(message.channelId).catch(() => null);
  // Older tickets: 🆕, 🆕- or 🆕・ (before the prefix was a setting).
  const name = ch?.name, prefix = t.newPrefix ?? (name?.startsWith(NEW_EMOJI) ? name.match(/^🆕[-・]?/u)[0] : '');
  const after = t.answeredPrefix ?? '';
  if (name && (prefix || after) && name.startsWith(prefix) && !(after && name.startsWith(after))) {
    await ch.edit({ name: after + (name.slice(prefix.length) || 'ticket'), reason: 'Ticket answered' }).catch((e) => console.error(e));
  }
}

/**
 * A new ticket's name: the opener's username and discriminator, as "name#1234" where the community keeps channel names as
 * typed (TEXT_CHANNEL_FLEXIBLE_NAMES), else in the lowercase-and-hyphens form Fluxer allows ("name-1234").
 */
export function ticketName(guild, user) {
  const tag = user.discriminator && user.discriminator !== '0' ? `#${user.discriminator}` : '';
  if (guild.features?.includes('TEXT_CHANNEL_FLEXIBLE_NAMES')) return `${user.username}${tag}`;
  return `${user.username}${tag}`.toLowerCase().replace('#', '-').replace(/[^a-z0-9_-]/g, '') || 'ticket';
}

// guild:user -> the open in progress, so a double-click on 🎫 doesn't make two tickets.
const opening = new Map();
/** Open a ticket for `user` (by staff member `by`, if they opened it for them), or find their open one. Returns { id, existing }. */
function openTicket(guild, channels, user, ...rest) {
  const k = `${guild.id}:${user.id}`;
  if (!opening.has(k)) opening.set(k, createTicket(guild, channels, user, ...rest).finally(() => opening.delete(k)));
  return opening.get(k);
}
async function createTicket(guild, channels, user, subject, PREFIX, opts = {}, by = null) {
  const newPrefix = ticketSetting(opts, 'ticketNewPrefix'), answeredPrefix = ticketSetting(opts, 'ticketAnsweredPrefix'), closeEmoji = ticketSetting(opts, 'ticketCloseEmoji'), notPlannedEmoji = ticketSetting(opts, 'ticketNotPlannedEmoji');
  const tickets = load();
  const open = Object.entries(tickets).find(([, t]) => t.guild === guild.id && t.owner === user.id);
  // Still there? (a ticket channel deleted by hand shouldn't block a new one)
  if (open && (await channels.fetch(open[0]).catch(() => null))) return { id: open[0], existing: true };
  const ch = await guild.createChannel({
    name: newPrefix + ticketName(guild, user).slice(0, 100 - newPrefix.length),
    type: 0, parentId: opts.ticketCategory?.trim() || null, topic: subject,
    permissionOverwrites: ticketOverwrites(guild, user.id),
  });
  await toTop(guild, ch.id, opts.ticketCategory?.trim(), opts.ticketTranscriptForum?.trim());
  const at = new Date().toISOString();
  const t = { owner: user.id, guild: guild.id, subject, at, lastAt: at, spoken: false, replied: false, newPrefix, answeredPrefix };
  update((all) => { if (open) delete all[open[0]]; all[ch.id] = t; });
  const react = [closeEmoji && `${closeEmoji} to close it as completed`, notPlannedEmoji && `${notPlannedEmoji} to close it as not planned`].filter(Boolean);
  const cmds = `\`${PREFIX}tcc\` here if it's solved or \`${PREFIX}tcn\` if not`;
  const how = (react.length ? `Use ${cmds}, or react below with ${react.join(', or ')}.` : `Use ${cmds} to close it.`)
    + (react.length ? ` Staff can react with ${URGENT_EMOJI} to ask another staff member to take a look.` : ''); // 🚨 is only added with the close reactions
  const welcome = await channels.send(ch.id, by ? `🎫 <@${by.id}> opened a ticket with <@${user.id}>: ${subject}\n${how}` : `🎫 <@${user.id}> opened a ticket: ${subject}\nStaff will be with you soon. ${how}`).catch(() => null);
  if (welcome?.id && react.length) {
    Object.assign(t, { closeMsg: welcome.id, closeEmoji: closeEmoji || null, notPlannedEmoji: notPlannedEmoji || null });
    update((all) => { if (all[ch.id]) all[ch.id] = t; });
    for (const e of [closeEmoji, notPlannedEmoji, URGENT_EMOJI]) if (e) await welcome.react(e).catch(() => {});
  }
  return { id: ch.id, existing: false };
}

/** Move new ticket `id` to the top of category `cat` (Fluxer puts it after the other text channels), or just below the transcript forum if that's on top. Never throws. */
export async function toTop(guild, id, cat, forum) {
  if (!cat || !guild.client?.rest) return;
  const first = [...(guild.channels?.values?.() ?? [])].filter((c) => c.parentId === cat && c.id !== id).sort((a, b) => (a.position ?? 0) - (b.position ?? 0))[0];
  await guild.client.rest.patch(`/guilds/${guild.id}/channels`, { body: [{ id, preceding_sibling_id: first && first.id === forum ? forum : null }], auth: true })
    .catch((e) => console.error(`ticket position: ${e.message}`));
}

/** A 🎫 reaction on one of the community's ticket panels (`ticketPanels`, message IDs) opens a ticket for the reactor; the close emoji on a ticket's first message closes it. */
export async function onTicketReaction(client, p, guilds) {
  if (p.userId === client.user?.id) return;
  const guild = p.reaction?.guild;
  const tickets = load(), t = tickets[p.channelId];
  if (guild && t?.closeMsg && t.closeMsg === p.messageId && p.emoji?.name === URGENT_EMOJI) {
    const member = p.member ?? (await guild.members.resolve(p.userId).catch(() => null));
    // Taken off either way, so it can be used again later (needs Manage Messages; harmless without).
    await client.channels.fetchMessage(p.channelId, p.messageId).then((m) => m.removeReaction(URGENT_EMOJI, p.userId)).catch(() => {});
    if (!member?.permissions?.has(PermissionFlags.ModerateMembers) || t.urgent) return; // staff only; already marked
    const ch = await client.channels.fetch(p.channelId).catch(() => null);
    // Everyone who has written in it so far (its newest 100 messages) and the marker: none of them clears it.
    const msgs = await ch?.messages?.fetch?.({ limit: 100 }).catch(() => null);
    const seen = [...new Set([member.id, ...[...(msgs?.values?.() ?? [])].filter((m) => !m.author?.bot).map((m) => m.author.id)])];
    t.urgent = { by: member.id, seen };
    update((all) => { if (all[p.channelId]) all[p.channelId].urgent = t.urgent; });
    if (ch?.name) await ch.edit({ name: URGENT_PREFIX + baseName(t, ch.name), reason: `Ticket needs another staff member (${userTag(member.user) ?? member.id})` }).catch((e) => console.error(e));
    const admin = [...(guild.roles?.values?.() ?? [])].find((r) => r.name?.toLowerCase() === 'admin'); // pinged, and only it
    return client.channels.send(p.channelId, { content: `🚨 <@${member.id}> asked another staff member to take a look at this ticket.${admin ? ` <@&${admin.id}>` : ''}`, allowedMentions: admin ? { roles: [admin.id] } : { parse: [] } }).catch(() => {});
  }
  if (guild && t?.closeMsg && t.closeMsg === p.messageId) {
    // Tickets opened before there were two have one close emoji (❌ if none was stored), and no outcome.
    const e = p.emoji?.name, as = !('notPlannedEmoji' in t) ? (e === (t.closeEmoji ?? '❌') ? '' : null)
      : e === t.closeEmoji ? 'completed' : e === t.notPlannedEmoji ? 'not planned' : null;
    if (as === null) return;
    const member = p.member ?? (await guild.members.resolve(p.userId).catch(() => null));
    if (member && canClose(t, member)) {
      const opts = guilds[guild.id] ?? {}, by = { id: member.id, name: userTag(member.user) ?? member.id, as };
      return closeTicket(client.channels, p.channelId, tickets, { opts, by, guild }).catch((e) => client.channels.send(p.channelId, transcriptError(e)).catch(() => {}));
    }
    // Anyone else: take it back off (needs Manage Messages; harmless without).
    return client.channels.fetchMessage(p.channelId, p.messageId).then((m) => m.removeReaction(p.emoji.name, p.userId)).catch(() => {});
  }
  if (p.emoji?.name !== TICKET_EMOJI) return;
  const opts = (guild && guilds[guild.id]) ?? {}, { prefix, ticketPanels = [] } = opts;
  if (!ticketPanels.includes(p.messageId)) return;
  // Take the reaction back off, so the panel stays reusable (needs Manage Messages; harmless without).
  client.channels.fetchMessage(p.channelId, p.messageId).then((m) => m.removeReaction(TICKET_EMOJI, p.userId)).catch(() => {});
  const member = p.member ?? (await guild.members.resolve(p.userId));
  if (member.user?.bot) return; // anyone else, even with no role: the panel is how members reach staff
  const opened = await openTicket(guild, client.channels, member.user, 'Opened from the ticket panel', prefix || '%', opts);
  if (opened.existing) await client.channels.send(opened.id, `<@${p.userId}> you already have this ticket open.`).catch(() => {});
}

/** Is `channelId` a ticket opened by `userId`? (A member with no role may still close their own ticket.) */
export const isTicketOwner = (channelId, userId) => load()[channelId]?.owner === userId;
/** Who opened ticket `channelId`, or null if it isn't one. */
export const ticketOwner = (channelId) => load()[channelId]?.owner ?? null;

export async function ticketCommand(key, message, args, mod, PREFIX, opts = {}, user = null) {
  const { ticketPinCategory } = opts;
  const channels = message.client.channels;
  if (key === 'ticket') {
    const subject = args.join(' ').trim().slice(0, 200) || 'No subject';
    const t = await openTicket(message.guild, channels, user ?? message.author, subject, PREFIX, opts, user && message.author);
    if (t.existing) return message.reply(user ? `❌ **${userTag(user)}** already has an open ticket: <#${t.id}>` : `❌ You already have an open ticket: <#${t.id}>`);
    return message.reply(user ? `🎫 Ticket opened with **${userTag(user)}**: <#${t.id}>` : `🎫 Ticket opened: <#${t.id}>`);
  }
  const tickets = load();
  const t = tickets[message.channelId];
  if (!t) return message.reply('❌ This is not a ticket channel.');
  if (key === 'pin') {
    if (!mod.permissions.has(PermissionFlags.ModerateMembers)) return message.reply('❌ Only staff can pin a ticket.');
    const name = args.join(' ').trim().slice(0, 100), cat = ticketPinCategory?.trim();
    if (!name && !cat) return message.reply(`❌ Give the ticket a new name (\`${PREFIX}pin <name>\`), or pick a category for pinned tickets in Settings › Tickets.`);
    try {
      const ch = await channels.fetch(message.channelId);
      // The new name keeps the status emoji (🟢・ / ‼️・) the ticket has now.
      const keep = ch.name && baseName(t, ch.name) !== ch.name ? ch.name.slice(0, ch.name.length - baseName(t, ch.name).length) : '';
      const full = name && (keep + baseName(t, name)).slice(0, 100);
      // Only the parent changes, so the ticket's private permissions stay.
      const edited = await ch.edit({ ...(full && { name: full }), ...(cat && { parentId: cat }), reason: `Ticket pinned by ${userTag(message.author)}` });
      t.pinned = true;
      update((all) => { if (all[message.channelId]) all[message.channelId].pinned = true; });
      return message.reply(`📌 Ticket pinned${name ? `, renamed to **${edited?.name ?? full}**` : ''}.`);
    } catch (e) {
      return message.reply(`❌ Couldn't pin the ticket (${e.message}). I need the Manage Channels permission${cat ? ', and the pinned category must still exist' : ''}.`);
    }
  }
  // close: %tcc / %tcn as completed / not planned; plain %tc only for the opener, staff must say which.
  if (!canClose(t, mod)) return message.reply('❌ Only the opener or staff can close this ticket.');
  if (key === 'tc' && t.owner !== mod.id) return message.reply(`❓ Was it solved? Close it with \`${PREFIX}tcc [reason]\` (or \`${PREFIX}ticket close completed\`) if it was, or \`${PREFIX}tcn [reason]\` (or \`${PREFIX}ticket close notplanned\`) if not.`);
  const as = { tcc: 'completed', tcn: 'not planned' }[key] ?? '';
  const reason = args.join(' ').trim().slice(0, 1500);
  await closeTicket(channels, message.channelId, tickets, { opts, by: { id: message.author.id, name: userTag(message.author), as }, guild: message.guild, reason })
    .catch((e) => message.reply(transcriptError(e)));
}
