// Pastebin links: each paste a member links is read and treated like part of their message. AutoMod checks its text
// (rules with "skip pastes" ticked, and mention spam, don't), and if it passes, the repo scan checks it on VirusTotal
// (not ClamAV/YARA: their rules raise false alarms on plain text) along with any GitHub/Radicle links in it.
import { runAutomod } from './automod.js';

const MAX_PASTES = 3, MAX_BYTES = 512e3; // Pastebin's own limit for free pastes is 512 KB
// pastebin.com/<id>, /raw/<id> or /dl/<id>; ids are 8 letters and digits.
const PASTE = /(?<![\w.-])(?:https?:\/\/)?(?:www\.)?pastebin\.com\/(?:raw\/|dl\/)?([A-Za-z0-9]{8})(?![\w/-])/giu;
/** The paste ids linked in `text`, unique, up to MAX_PASTES. */
export const pasteIds = (text) => [...new Set([...String(text ?? '').matchAll(PASTE)].map((m) => m[1]))].slice(0, MAX_PASTES);

export const paster = { fetch: (...a) => fetch(...a) }; // tests swap this
/** A paste's text, or null if it doesn't exist (or can't be read: then it isn't judged, as with unreadable images). */
async function readPaste(id) {
  try {
    const r = await paster.fetch(`https://pastebin.com/raw/${id}`, { headers: { 'user-agent': 'onyx-bot' }, signal: AbortSignal.timeout(10e3) });
    if (!r.ok || !/^text\/plain/i.test(r.headers.get('content-type') ?? '')) return null; // a missing paste is a 404 HTML page
    return Buffer.from(await r.arrayBuffer()).subarray(0, MAX_BYTES); // shortcut: reads it all before cutting; fine at Pastebin's sizes
  } catch { return null; }
}

/**
 * Read the pastes `message` links and run AutoMod on each, as if its text were the message. Returns true if AutoMod blocked
 * the message. Otherwise sets message.pastes ([{ path, name, size, kind, read, text }], as checkFiles takes them) for checkRepos.
 */
export async function checkPastes(message, opts = {}) {
  const ids = pasteIds(message.content);
  if (!ids.length) return false;
  const pastes = [];
  for (const id of ids) {
    const buf = await readPaste(id);
    if (!buf?.length) continue;
    const text = buf.toString('utf8');
    // The same message, with the paste as its text and no files: a block deletes the real message.
    const view = Object.assign(Object.create(message), { content: text, attachments: new Map(), paste: `pastebin.com/${id}` });
    if (await runAutomod(view, opts)) return true;
    pastes.push({ path: `pastebin.com/${id}`, name: `${id}.txt`, size: buf.length, kind: 2, read: async () => buf, text, noLocal: true }); // VirusTotal only: no ClamAV/YARA on text
  }
  message.pastes = pastes;
  return false;
}
