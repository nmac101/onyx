// Who gave a member each role, for %l: { "guild:user": { roleId: { by, at } } }, plus { _backfilled: { guildId: true } }.
// Filled from %ra (the mod who typed it), the audit log as it happens (roles given in Fluxer or by other bots), and once
// per community from the audit log's last 45 days. Entries for roles taken away again stay: %l only shows current roles.
import { readJson, writeJson } from './store.js';
import { UNDO_FILE } from './undo.js';

export const ROLEADD_FILE = process.env.ONYX_ROLEADD_FILE ?? new URL('./roleadds.json', import.meta.url);
const load = () => readJson(ROLEADD_FILE);
const save = (d) => writeJson(ROLEADD_FILE, d);
const idTime = (id) => new Date(Number((BigInt(id) >> 22n) + 1420070400000n)).toISOString();

/** Who gave `userId` each role they were given: { roleId: { by, at } }. */
export const roleGivers = (guildId, userId) => load()[`${guildId}:${userId}`] ?? {};

/** Note that `by` gave `userId` these roles. With `into` (loaded data), only into it: the caller saves. */
export function noteRoles(guildId, userId, roleIds, by, at = new Date().toISOString(), into = null) {
  const d = into ?? load(), k = `${guildId}:${userId}`;
  for (const r of roleIds) (d[k] ??= {})[r] = { by, at };
  if (!into) save(d);
}

/** The roles an audit log entry gave (type 25, member role update), or []. */
const added = (e) => {
  const c = e.changes?.find((x) => x.key === 'roles');
  return e.actionType === 25 && Array.isArray(c?.newValue) ? c.newValue.filter((r) => !(c.oldValue ?? []).includes(r)) : [];
};

/** A live audit log entry: roles given by a person or another bot. Onyx's own %ra is noted where it happens, with the mod. */
export function onAuditRoles(e, guild, client) {
  if (!e.targetId || !e.userId || e.userId === client.user?.id) return;
  const roles = added(e);
  if (roles.length) noteRoles(guild.id, e.targetId, roles, e.userId, idTime(e.id));
}

/**
 * Once per community: the role grants still in its audit log (Fluxer keeps 45 days), oldest first so the newest wins.
 * Grants by Onyx itself are credited to the mod whose %ra did it (from %u's history) when it can be found. Never throws.
 */
export async function backfillRoles(guild, client) {
  try {
    if (load()._backfilled?.[guild.id]) return;
    const entries = [];
    for (let before; ;) {
      const page = await client.rest.get(`/guilds/${guild.id}/audit-logs?action_type=25&limit=100${before ? `&before=${before}` : ''}`);
      const list = page?.audit_log_entries ?? [];
      entries.push(...list);
      if (list.length < 100) break;
      before = list.at(-1).id;
    }
    const undo = readJson(UNDO_FILE);
    const ours = Object.entries(undo).filter(([k]) => k.startsWith(`${guild.id}:`))
      .flatMap(([k, recs]) => recs.filter((r) => r.action === 'ra' && r.msg).map((r) => ({ ...r, by: k.split(':')[1], ms: Date.parse(idTime(r.msg)) })));
    const d = load();
    for (const raw of entries.reverse()) {
      const e = { id: raw.id, actionType: raw.action_type, userId: raw.user_id, targetId: raw.target_id, changes: (raw.changes ?? []).map((c) => ({ key: c.key, oldValue: c.old_value, newValue: c.new_value })) };
      const roles = added(e), at = idTime(e.id);
      if (!roles.length || !e.targetId) continue;
      // Onyx's own: the %ra on this user and role within a minute before.
      const mod = e.userId === client.user?.id && ours.find((r) => r.target === e.targetId && (r.roles ?? [r.role]).some((x) => roles.includes(x)) && Math.abs(Date.parse(at) - r.ms) < 60e3);
      noteRoles(guild.id, e.targetId, roles, mod ? mod.by : e.userId, at, d);
    }
    (d._backfilled ??= {})[guild.id] = true;
    save(d);
    console.log(`Role givers: ${entries.length} audit log entries read for ${guild.name}`);
  } catch (e) { console.error(`role givers backfill: ${e.message}`); }
}
