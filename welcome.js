// New members (Settings › Moderation): roles given on joining, and a welcome message. Bots get neither.
// shortcut: live joins only; someone who joins while the bot is offline gets nothing. Compare the member list at startup if that matters.
import { noteRoles } from './roleadds.js';

const RAID_JOINS = 10, RAID_MS = 60e3; // past this many joins in a minute: no messages, so a raid doesn't flood the channel
const joins = new Map(); // guildId -> [join times]

export async function onWelcome(client, member, opts = {}, now = Date.now()) {
  if (member.user?.bot) return;
  const guild = member.guild, given = [];
  for (const id of String(opts.autoRoles ?? '').match(/\d{15,}/g) ?? []) {
    await member.roles.add(id).then(() => given.push(id), (e) => console.error(`auto role ${id}: ${e.message}`));
  }
  if (given.length) noteRoles(guild.id, member.id, given, client.user?.id); // for %l
  if (!opts.welcomeChannel) return;
  const recent = [...(joins.get(guild.id) ?? []).filter((t) => now - t < RAID_MS), now];
  joins.set(guild.id, recent);
  if (recent.length > RAID_JOINS) return;
  const vars = { user: `<@${member.id}>`, name: member.user?.globalName || member.user?.username, server: guild.name, members: guild.memberCount };
  const content = (opts.welcomeMessage || 'Welcome to **{server}**, {user}!').replace(/\{(user|name|server|members)\}/g, (_, k) => vars[k]).slice(0, 2000);
  await client.channels.send(opts.welcomeChannel, { content, allowedMentions: { users: [member.id] } });
}
