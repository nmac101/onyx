// Invite cleanup: Fluxer caps a community's invites, so once there are LIMIT of them the least-used ones (oldest first
// on a tie) are deleted until there are fewer than LIMIT. Invites in the keep list (Settings › Moderation) are never deleted.
export const LIMIT = 990;

/** Invite codes from text: one per line or comma-separated, as a code or a link (fluxer.gg/x, fluxer.com/invite/x). */
export const parseKeep = (text) => String(text ?? '').split(/[\s,]+/).map((s) => s.replace(/[/?#]+$/, '').split(/[/?#]/).at(-1)).filter(Boolean);

/** The invites to delete: none below `limit`, otherwise enough of the least-used non-kept ones to get below it. */
export function pickDeletions(invites, keep, limit = LIMIT) {
  if (invites.length < limit) return [];
  const kept = new Set(keep);
  return invites.filter((i) => !kept.has(i.code))
    .sort((a, b) => (a.uses ?? 0) - (b.uses ?? 0) || (a.createdAt?.getTime() ?? 0) - (b.createdAt?.getTime() ?? 0))
    .slice(0, invites.length - limit + 1);
}

const busy = new Set(); // guild IDs being cleaned: invites created meanwhile are covered by the run already going
/** Check a community's invites and delete the extras. Never throws. */
export async function pruneInvites(guild, keepText) {
  if (busy.has(guild.id)) return;
  busy.add(guild.id);
  try {
    const all = await guild.fetchInvites();
    const gone = pickDeletions(all, parseKeep(keepText));
    let n = 0;
    for (const i of gone) await i.delete().then(() => n++, (e) => console.error(`invite ${i.code}: ${e.message}`));
    if (n) console.log(`Invites: ${all.length} in ${guild.name}, deleted ${n} least-used (${gone.map((i) => i.code).join(', ')})`);
  } catch (e) { console.error(`invite cleanup: ${e.message}`); } finally { busy.delete(guild.id); }
}
