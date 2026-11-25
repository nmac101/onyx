// Pause: deny Send Messages to @everyone in a channel (%c / %pause) or every channel normal members can see (%c! / %pause!).
// Running it again unpauses. Only the Send Messages bit of the @everyone overwrite is touched, and its previous
// state (allow / deny / unset) is saved so unpausing restores exactly that, e.g. an announcement channel stays locked.
import { PermissionFlags } from '@fluxerjs/core';
import { readFileSync, writeFileSync } from 'node:fs';
import { visibleTo } from './purge.js';

// { channelId: { guild, was: 'allow' | 'deny' | null } }: what Send Messages was for @everyone before the pause.
export const PAUSE_FILE = process.env.ONYX_PAUSE_FILE ?? new URL('./paused.json', import.meta.url);
const load = () => { try { return JSON.parse(readFileSync(PAUSE_FILE, 'utf8')); } catch { return {}; } };
const save = (p) => writeFileSync(PAUSE_FILE, JSON.stringify(p, null, 2));
const SEND = PermissionFlags.SendMessages;

/** Is this channel paused? Without a channel: is any channel in the guild paused? */
export function isPaused(channelId, guildId) {
  const paused = load();
  return channelId ? Object.hasOwn(paused, channelId) : Object.values(paused).some((p) => p.guild === guildId);
}

async function setPaused(ch, guildId, pause, paused) {
  const cur = ch.permissionOverwrites.toJSON().find((o) => o.id === guildId);
  let allow = BigInt(cur?.allow ?? 0) & ~SEND, deny = BigInt(cur?.deny ?? 0) & ~SEND;
  if (pause) {
    const was = BigInt(cur?.allow ?? 0) & SEND ? 'allow' : BigInt(cur?.deny ?? 0) & SEND ? 'deny' : null;
    await ch.permissionOverwrites.edit(guildId, { type: 0, allow: String(allow), deny: String(deny | SEND) });
    paused[ch.id] = { guild: guildId, was };
  } else {
    const was = paused[ch.id]?.was;
    if (was === 'allow') allow |= SEND;
    if (was === 'deny') deny |= SEND;
    if (allow || deny || was) await ch.permissionOverwrites.edit(guildId, { type: 0, allow: String(allow), deny: String(deny) });
    else if (cur) await ch.permissionOverwrites.delete(guildId); // we created it and it's now empty
    delete paused[ch.id];
  }
}

/** %c: toggle this channel. %c!: unpause every paused channel if any, else pause every channel normal members see. */
export async function pauseCommand(message, name, { purgeRole } = {}) {
  const guild = message.guild, paused = load();
  try {
    if (name === 'c') {
      const ch = guild.channels.get(message.channelId);
      if (!ch?.permissionOverwrites) return { error: "❌ I can't pause this channel." };
      const pause = !Object.hasOwn(paused, ch.id);
      const err = await setPaused(ch, guild.id, pause, paused).then(() => null, (e) => e);
      if (err) return { error: `❌ Couldn't ${pause ? 'pause' : 'unpause'} this channel: ${err.message}` };
      return { text: pause ? '⏸️ This channel is paused: only staff can send messages. Use the same command again to unpause.' : '▶️ This channel is unpaused.' };
    }
    const ids = Object.keys(paused).filter((id) => paused[id].guild === guild.id);
    for (const id of ids) if (!guild.channels.get(id)) delete paused[id]; // deleted while paused: forget it
    const mine = ids.map((id) => guild.channels.get(id)).filter(Boolean);
    const pause = !mine.length;
    const channels = pause ? [...guild.channels.values()].filter((c) => c.isTextBased() && c.permissionOverwrites && visibleTo(guild, c, purgeRole?.trim())) : mine;
    let failed = 0;
    for (const ch of channels) await setPaused(ch, guild.id, pause, paused).catch((e) => (failed++, console.error(`pause #${ch.name}: ${e.message}`)));
    const n = channels.length - failed;
    const note = failed ? ` ${failed} failed (check my permissions).` : '';
    return { text: (pause ? `⏸️ Paused ${n} channel(s). Run it again to unpause them all.` : `▶️ Unpaused ${n} channel(s).`) + note };
  } finally {
    save(paused);
  }
}
