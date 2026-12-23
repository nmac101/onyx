// JSON data files. Writes go to a temp file that is then renamed over the real one, so a crash mid-write leaves the
// old file intact. A file that exists but won't parse is moved aside (not treated as empty and overwritten).
import { readFileSync, renameSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const path = (f) => (f instanceof URL ? fileURLToPath(f) : String(f));

export const readJson = (f, empty = {}) => {
  const p = path(f);
  let text;
  try { text = readFileSync(p, 'utf8'); } catch (e) { if (e.code === 'ENOENT') return empty; throw e; }
  try { return JSON.parse(text); } catch {
    const aside = `${p}.corrupt-${Date.now()}`;
    renameSync(p, aside);
    console.error(`${p} is not valid JSON; moved it to ${aside} and starting it empty`);
    return empty;
  }
};

export const writeJson = (f, data, space) => {
  const p = path(f);
  writeFileSync(`${p}.tmp`, JSON.stringify(data, null, space), { mode: 0o600 });
  renameSync(`${p}.tmp`, p);
};
