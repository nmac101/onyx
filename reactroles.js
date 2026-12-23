// Reaction roles: panels (web UI › Reaction roles) where reacting gives a role and removing the reaction takes it.
// Stored per community in config.json: reactionRoles: { messageId: { emojiKey: roleId } }.
import { findRole } from './roles.js';
import { noteRoles } from './roleadds.js';

/** A reaction's key: a custom emoji's ID, else the emoji itself. */
export const emojiKey = (e) => e?.id ?? e?.name;

/**
 * One per line, "<emoji> <role>": a standard emoji or a server one (<:name:id>), then the role by name, ID or @mention.
 * Returns { pairs: [{ emoji, key, role }], errors }.
 */
export function parseReactionRoles(guild, text) {
  const pairs = [], errors = [];
  for (const line of String(text ?? '').split('\n').map((l) => l.trim()).filter(Boolean)) {
    const m = line.match(/^(\S+?)\s*[:=-]?\s+(.+)$/);
    if (!m) { errors.push(`"${line}": write an emoji, a space, then the role`); continue; }
    const custom = m[1].match(/^<a?:\w+:(\d+)>$/), role = findRole(guild, m[2].trim());
    const key = custom?.[1] ?? m[1];
    if (!custom && /[<>:]|^\w+$/.test(m[1])) errors.push(`"${line}": "${m[1]}" isn't an emoji (server emojis look like <:name:id>)`);
    else if (!role) errors.push(`"${line}": no role matches "${m[2].trim()}"`);
    else if (pairs.some((p) => p.key === key)) errors.push(`"${line}": ${m[1]} is used twice`);
    else pairs.push({ emoji: m[1], key, role });
  }
  if (!pairs.length && !errors.length) errors.push('add at least one "<emoji> <role>" line');
  if (pairs.length > 20) errors.push('20 reactions at most per message');
  return { pairs, errors };
}

/** A reaction added (`add`) or removed on a reaction role panel: give or take its role. */
export async function onReactionRole(client, p, guilds, add) {
  const guild = p.reaction?.guild;
  const roleId = guild && guilds[guild.id]?.reactionRoles?.[p.messageId]?.[emojiKey(p.emoji)];
  if (!roleId || p.userId === client.user?.id) return;
  const member = p.member ?? (await guild.members.resolve(p.userId).catch(() => null));
  if (!member || member.user?.bot || member.roles.roleIds.includes(roleId) === add) return;
  await (add ? member.roles.add(roleId) : member.roles.remove(roleId));
  if (add) noteRoles(guild.id, member.id, [roleId], member.id); // for %l: they took it themselves
}
