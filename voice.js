// Join to Create: joining a hub voice channel creates a personal voice channel, private to its creator until they
// first join it (then it gets the hub's permissions). It's deleted when the creator leaves (disconnecting anyone
// else) or when it's empty.
import { readFileSync, writeFileSync } from 'node:fs';
import { Routes } from '@fluxerjs/core';

// Temp channels, kept across restarts so leftovers still get cleaned up: { channelId: { owner, guild, hub, private } }.
export const VOICE_FILE = process.env.ONYX_VOICE_FILE ?? new URL('./voice.json', import.meta.url);
const temp = new Map((() => {
  try {
    const d = JSON.parse(readFileSync(VOICE_FILE, 'utf8'));
    return Array.isArray(d) ? d.map((id) => [id, {}]) : Object.entries(d); // array: older format, just IDs
  } catch { return []; }
})());
const save = () => writeFileSync(VOICE_FILE, JSON.stringify(Object.fromEntries(temp)));

export const PENDING_MS = 120e3;
const VIEW_CONNECT = (1n << 10n) | (1n << 20n); // ViewChannel | Connect

// "user:connection" -> voice channel ID (Fluxer allows several connections per user).
const voice = new Map();
const occupied = (channelId, userId) => [...voice].some(([k, ch]) => ch === channelId && (!userId || k.startsWith(`${userId}:`)));

async function remove(client, channelId) {
  temp.delete(channelId);
  save();
  await client.channels.fetch(channelId).then((c) => c.delete()).catch((e) => console.error(`jtc delete ${channelId}: ${e.message}`));
}

/** The hub's overwrites, or a private version of them: VIEW/CONNECT denied to every role, allowed only to `owner`. */
export function overwrites(hub, guildId, owner) {
  const list = hub?.permissionOverwrites?.toJSON?.() ?? [];
  if (!owner) return list;
  const roles = list.filter((o) => o.type === 0 && o.id !== guildId).map((o) => ({
    id: o.id, type: 0, allow: String(BigInt(o.allow) & ~VIEW_CONNECT), deny: String(BigInt(o.deny) | VIEW_CONNECT),
  }));
  const everyone = list.find((o) => o.id === guildId) ?? { allow: '0', deny: '0' };
  return [
    { id: guildId, type: 0, allow: String(BigInt(everyone.allow) & ~VIEW_CONNECT), deny: String(BigInt(everyone.deny) | VIEW_CONNECT) },
    ...roles,
    { id: owner, type: 1, allow: String(VIEW_CONNECT), deny: '0' },
  ];
}

/** "id1, id2" from the settings -> Set of hub channel IDs. */
export const parseHubs = (str) => new Set(String(str ?? '').match(/\d{15,}/g) ?? []);

/** Seed who is where from READY/GUILD_CREATE voice states. */
export function onVoiceSync({ voiceStates }) {
  for (const s of voiceStates) if (s.channel_id) voice.set(`${s.user_id}:${s.connection_id ?? ''}`, s.channel_id);
}

/** Delete temp channels nobody is in (e.g. emptied while the bot was offline). */
export async function cleanup(client) {
  for (const id of [...temp.keys()]) if (!occupied(id)) await remove(client, id);
}

export async function onVoiceState(client, s, hubs) {
  const key = `${s.user_id}:${s.connection_id ?? ''}`;
  const prev = voice.get(key);
  if (s.channel_id) voice.set(key, s.channel_id);
  else voice.delete(key);

  // Creator's first join: open it up with the hub's permissions.
  const joined = temp.get(s.channel_id);
  if (joined?.private && joined.owner === s.user_id) {
    joined.private = false;
    save();
    const hub = client.guilds.get(joined.guild)?.channels.get(joined.hub);
    await client.channels.fetch(s.channel_id).then((c) => c.edit({ permissionOverwrites: overwrites(hub, joined.guild) }))
      .catch((e) => console.error(`jtc open ${s.channel_id}: ${e.message}`));
  }

  const left = prev && prev !== s.channel_id && temp.get(prev);
  if (left && ((left.owner === s.user_id && !occupied(prev, s.user_id)) || !occupied(prev))) await remove(client, prev);

  if (!s.channel_id || !hubs.has(s.channel_id) || !s.guild_id || s.user_id === client.user?.id) return;
  const guild = client.guilds.get(s.guild_id);
  if (!guild) return;
  try {
    const member = await guild.members.resolve(s.user_id);
    const name = s.member?.nick || member.user.globalName || member.user.username;
    const hub = guild.channels.get(s.channel_id);
    const ch = await guild.createChannel({
      name: `${name}'s channel`.slice(0, 100), type: 2, parentId: hub?.parentId ?? null,
      permissionOverwrites: overwrites(hub, s.guild_id, s.user_id),
    });
    temp.set(ch.id, { owner: s.user_id, guild: s.guild_id, hub: s.channel_id, private: true });
    save();
    // Right below the hub. Raw REST: the library's setChannelPositions drops preceding_sibling_id.
    await client.rest.patch(Routes.guildChannels(s.guild_id), { body: [{ id: ch.id, preceding_sibling_id: s.channel_id }], auth: true })
      .catch((e) => console.error(`jtc position: ${e.message}`));
    // Fluxer refuses to move the owner or anyone whose top role isn't below the bot's (or who already left voice):
    // then DM them a URL to join it themselves (a <#id> mention shows as #unknown-channel in DMs),
    // and drop it if still empty after PENDING_MS.
    await member.move(ch.id, s.connection_id).catch(async (e) => {
      console.error(`jtc move ${member.user.username}: ${e.message}; sent a link instead`);
      const url = `${client.instance?.endpoints?.webapp ?? 'https://web.fluxer.app'}/channels/${s.guild_id}/${ch.id}`;
      await member.user.createDM().then((dm) => dm.send(`🔊 Your voice channel is ready, join it here: ${url}`)).catch(() => {});
      setTimeout(() => temp.has(ch.id) && !occupied(ch.id) && remove(client, ch.id), PENDING_MS).unref(); // unref: don't hold the process open
    });
  } catch (err) {
    console.error(`jtc create: ${err.message}`); // e.g. missing Manage Channels / Move Members
  }
}
