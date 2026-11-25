// Slowmode: %s [length|off] [#channel] (%slowmode) sets how long members must wait between messages in one channel (this
// one unless a #channel is given); %s! [length|off] (%slowmode! / %slowmode all) does it in every text channel @everyone
// can see. Fluxer lets staff with Manage Messages or Manage Channels skip the wait.
import { parseDuration } from './bot.js';
import { visibleTo } from './purge.js';

export const MAX_SECONDS = 6 * 3600; // 6 hours, the usual limit
const isChannel = (x) => /^<#\d+>$/.test(x);
/** 90 -> "1m30s", 0 -> "off". */
export const showSecs = (s) => (!s ? 'off' : [[3600, 'h'], [60, 'm'], [1, 's']].reduce((o, [n, u]) => (s >= n ? ((o += Math.floor(s / n) + u), (s %= n), o) : o), ''));

/** "10s", "1m30s", "off", "0" -> seconds, or null. */
export function parseSlow(x) {
  if (/^(off|0)$/i.test(x ?? '')) return 0;
  const ms = parseDuration(x);
  return ms && ms % 1000 === 0 && ms / 1000 <= MAX_SECONDS ? ms / 1000 : null;
}

/** Set a channel's slowmode; returns its change ({ channel, was, set }) or null if it already was that. */
async function setSlow(ch, secs) {
  const was = ch.rateLimitPerUser ?? 0;
  if (was === secs) return null;
  await ch.edit({ rateLimitPerUser: secs });
  return { channel: ch.id, was, set: secs };
}

/** Returns { text, changes: [{ channel, was, set }] } (for %u) or { error }. */
export async function slowmodeCommand(message, name, args, PREFIX) {
  const guild = message.guild;
  const chArg = args.find(isChannel), lenArg = args.find((a) => !isChannel(a));
  const usage = name === 's' ? `\`${PREFIX}s <length|off> [#channel]\`` : `\`${PREFIX}s! <length|off>\``;
  const here = name === 's' ? guild.channels.get(chArg ? chArg.slice(2, -1) : message.channelId) : null;
  if (name === 's' && !here?.edit) return { error: "❌ I can't find that channel." };
  if (lenArg === undefined) {
    if (name === 's') return { error: `🐢 Slowmode in <#${here.id}> is **${showSecs(here.rateLimitPerUser ?? 0)}**. Change it with ${usage}, e.g. \`${PREFIX}s 10s\`.` };
    return { error: `Usage: ${usage}, e.g. \`${PREFIX}s! 30s\` or \`${PREFIX}s! off\`.` };
  }
  const secs = parseSlow(lenArg);
  if (secs === null) return { error: `Usage: ${usage}. The length is a number and a unit (s, m or h) up to 6h, such as 10s, 1m or 1h30m; or off.` };
  const channels = here ? [here] : [...guild.channels.values()].filter((c) => c.isTextBased?.() && c.edit && c.permissionOverwrites && visibleTo(guild, c, ''));
  const changes = [];
  let failed = 0;
  for (const ch of channels) {
    try { const c = await setSlow(ch, secs); if (c) changes.push(c); } catch (e) { failed++; console.error(`slowmode #${ch.name}: ${e.message}`); }
  }
  if (here && failed) return { error: `❌ Couldn't change the slowmode in <#${here.id}> (check my Manage Channels permission).` };
  const what = secs ? `🐢 Slowmode **${showSecs(secs)}**` : '🐇 Slowmode off';
  const note = failed ? ` ${failed} channel(s) failed (check my permissions).` : '';
  return { changes, text: here ? `${what} in <#${here.id}>.` : `${what} in ${changes.length} channel(s) everyone can see${changes.length < channels.length - failed ? ` (${channels.length - failed - changes.length} already were)` : ''}.${note}` };
}

/** %u: put back what a slowmode command changed, except channels someone changed again since. Returns the text. */
export async function undoSlowmode(guild, rec) {
  let n = 0, skipped = 0;
  for (const c of rec.changes ?? []) {
    const ch = guild.channels.get(c.channel);
    if (!ch?.edit || (ch.rateLimitPerUser ?? 0) !== c.set) { skipped++; continue; }
    await ch.edit({ rateLimitPerUser: c.was }).then(() => n++, () => skipped++);
  }
  const one = rec.action === 's' && rec.changes?.length === 1;
  return `↩️ ${one && n ? `Slowmode in <#${rec.changes[0].channel}> is back to ${showSecs(rec.changes[0].was)}` : `Put the slowmode back in ${n} channel(s)`}.${skipped ? ` ${skipped} left alone (changed since, or gone).` : ''}`;
}
