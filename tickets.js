// Tickets: 🎫 on a ticket panel (anyone, even with no role) or `%open [subject]` (Manage Channels) opens a private text channel for the opener and staff; `%close` in it deletes it.
// Staff = roles with Moderate Members (Administrators see every channel anyway).
import { PermissionFlags } from '@fluxerjs/core';
import { readFileSync, writeFileSync } from 'node:fs';
import { parseDuration } from './bot.js';

// `%pin [new name]` in it (staff) moves it to the pinned tickets category and renames it.
// Settings › Tickets (defaults in TICKET_DEFAULTS; empty turns each off):
// - a new ticket's name starts with `ticketNewPrefix` (🆕・) until someone other than its opener writes in it;
// - `ticketCloseEmoji` (❌) on its first message (the bot's welcome, `closeMsg`) closes it, for the opener or staff;
// - it closes itself if nobody writes in it in its first `ticketSilentClose` (10m), or nobody has for `ticketIdleClose` (3d);
//   pinned ones stay unless `ticketPinnedClose`.
// Open tickets: { channelId: { owner, guild, subject, at, lastAt, spoken, pinned, replied, newPrefix, closeMsg, closeEmoji } }
// (lastAt: newest message by a person; spoken: false until the first one; replied: false while it has the prefix;
// newPrefix / closeEmoji: the ones it was opened with. All absent on older tickets.)
export const TICKET_FILE = process.env.ONYX_TICKET_FILE ?? new URL('./tickets.json', import.meta.url);
const load = () => { try { return JSON.parse(readFileSync(TICKET_FILE, 'utf8')); } catch { return {}; } };
const save = (t) => writeFileSync(TICKET_FILE, JSON.stringify(t, null, 2));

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
export const NEW_EMOJI = '🆕';
export const CLOSE_EMOJI = '❌';
export const TICKET_DEFAULTS = { ticketNewPrefix: `${NEW_EMOJI}・`, ticketCloseEmoji: CLOSE_EMOJI, ticketSilentClose: '10m', ticketIdleClose: '3d' };
/** A community's ticket setting: the default while never saved; saved empty means off. */
export const ticketSetting = (opts, k) => opts?.[k] ?? TICKET_DEFAULTS[k];
/** A ticket duration setting in ms; 0 = off (empty, off or 0). */
export const ticketMs = (opts, k) => { const v = String(ticketSetting(opts, k)).trim(); return !v || /^(off|0)$/i.test(v) ? 0 : parseDuration(v) ?? 0; };

/** Delete ticket `channelId` and forget it. */
async function closeTicket(channels, channelId, tickets = load()) {
  delete tickets[channelId];
  save(tickets);
  await channels.fetch(channelId).then((c) => c.delete());
}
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
    if (silent || (idleMs && now - last >= idleMs)) await closeTicket(client.channels, id).catch(() => {}); // channel already gone: forgotten anyway
  }
}

/** A message by a person in a ticket: notes the time; the first one from anyone but its opener takes the new-ticket prefix off its name. */
export async function noteTicketReply(message) {
  const tickets = load(), t = tickets[message.channelId];
  if (!t) return;
  t.lastAt = new Date().toISOString();
  if (t.spoken === false) t.spoken = true;
  const answered = t.replied === false && message.author.id !== t.owner;
  if (answered) t.replied = true;
  save(tickets);
  if (!answered) return;
  const ch = await message.client.channels.fetch(message.channelId).catch(() => null);
  // Older tickets: 🆕, 🆕- or 🆕・ (before the prefix was a setting).
  const name = ch?.name, prefix = t.newPrefix ?? (name?.startsWith(NEW_EMOJI) ? name.match(/^🆕[-・]?/u)[0] : '');
  if (prefix && name?.startsWith(prefix)) await ch.edit({ name: name.slice(prefix.length) || 'ticket', reason: 'Ticket answered' }).catch((e) => console.error(e));
}

/** Open a ticket for `user`, or find their open one. Returns { id, existing }. */
async function openTicket(guild, channels, user, subject, PREFIX, opts = {}) {
  const newPrefix = ticketSetting(opts, 'ticketNewPrefix'), closeEmoji = ticketSetting(opts, 'ticketCloseEmoji');
  const tickets = load();
  const open = Object.entries(tickets).find(([, t]) => t.guild === guild.id && t.owner === user.id);
  // Still there? (a ticket channel deleted by hand shouldn't block a new one)
  if (open && (await channels.fetch(open[0]).catch(() => null))) return { id: open[0], existing: true };
  if (open) delete tickets[open[0]];
  const ch = await guild.createChannel({
    name: newPrefix + (`ticket-${user.username}`.toLowerCase().replace(/[^a-z0-9_-]/g, '').slice(0, 100 - newPrefix.length) || 'ticket'),
    type: 0, parentId: opts.ticketCategory?.trim() || null, topic: subject,
    permissionOverwrites: ticketOverwrites(guild, user.id),
  });
  const at = new Date().toISOString();
  const t = (tickets[ch.id] = { owner: user.id, guild: guild.id, subject, at, lastAt: at, spoken: false, replied: false, newPrefix });
  save(tickets);
  const how = closeEmoji ? `Use \`${PREFIX}close\` here, or react with ${closeEmoji} below, to close it.` : `Use \`${PREFIX}close\` here to close it.`;
  const welcome = await channels.send(ch.id, `🎫 <@${user.id}> opened a ticket: ${subject}\nStaff will be with you soon. ${how}`).catch(() => null);
  if (welcome?.id && closeEmoji) {
    Object.assign(t, { closeMsg: welcome.id, closeEmoji });
    save(tickets);
    await welcome.react(closeEmoji).catch(() => {});
  }
  return { id: ch.id, existing: false };
}

/** A 🎫 reaction on one of the community's ticket panels (`ticketPanels`, message IDs) opens a ticket for the reactor; the close emoji on a ticket's first message closes it. */
export async function onTicketReaction(client, p, guilds) {
  if (p.userId === client.user?.id) return;
  const guild = p.reaction?.guild;
  const tickets = load(), t = tickets[p.channelId];
  if (guild && t?.closeMsg && t.closeMsg === p.messageId) {
    const closeEmoji = t.closeEmoji ?? CLOSE_EMOJI;
    if (p.emoji?.name !== closeEmoji) return;
    const member = p.member ?? (await guild.members.resolve(p.userId).catch(() => null));
    if (member && canClose(t, member)) return closeTicket(client.channels, p.channelId, tickets);
    // Anyone else: take it back off (needs Manage Messages; harmless without).
    return client.channels.fetchMessage(p.channelId, p.messageId).then((m) => m.removeReaction(closeEmoji, p.userId)).catch(() => {});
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

/** Is `channelId` a ticket opened by `userId`? (A member with no role may still %close their own ticket.) */
export const isTicketOwner = (channelId, userId) => load()[channelId]?.owner === userId;

export async function ticketCommand(key, message, args, mod, PREFIX, opts = {}) {
  const { ticketPinCategory } = opts;
  const channels = message.client.channels;
  if (key === 'ticket') {
    const subject = args.join(' ').trim().slice(0, 200) || 'No subject';
    const t = await openTicket(message.guild, channels, message.author, subject, PREFIX, opts);
    return message.reply(t.existing ? `❌ You already have an open ticket: <#${t.id}>` : `🎫 Ticket opened: <#${t.id}>`);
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
      // Only the parent changes, so the ticket's private permissions stay.
      const edited = await ch.edit({ ...(name && { name }), ...(cat && { parentId: cat }), reason: `Ticket pinned by ${message.author.username}` });
      t.pinned = true;
      save(tickets);
      return message.reply(`📌 Ticket pinned${cat ? ` in <#${cat}>` : ''}${name ? `, renamed to **${edited?.name ?? name}**` : ''}.`);
    } catch (e) {
      return message.reply(`❌ Couldn't pin the ticket (${e.message}). I need the Manage Channels permission${cat ? ', and the pinned category must still exist' : ''}.`);
    }
  }
  // close
  if (!canClose(t, mod)) return message.reply('❌ Only the opener or staff can close this ticket.');
  await closeTicket(channels, message.channelId, tickets);
}
