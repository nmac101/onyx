// Custom scripts: Lua 5.4 (wasmoon) run as commands, with one Lua function per bot command (see LUA in bot.js).
import { LuaFactory } from 'wasmoon';
import { readFileSync } from 'node:fs';

// Per community: { guildId: { name: luaCode } }.
export const SCRIPT_FILE = process.env.ONYX_SCRIPT_FILE ?? new URL('./scripts.json', import.meta.url);
export const customScripts = (guildId) => { try { return JSON.parse(readFileSync(SCRIPT_FILE, 'utf8'))[guildId] ?? {}; } catch { return {}; } };

export const SCRIPT_TIMEOUT_MS = Number(process.env.ONYX_SCRIPT_TIMEOUT_MS ?? 30e3);
const MEMORY_MAX = 16 * 1024 * 1024;
const factory = new LuaFactory();

// Sandbox: no files, processes, bytecode or debug hooks (debug.sethook could remove the timeout).
// pcall/xpcall/coroutine.resume would swallow the timeout error, so they rethrow it once the time is up.
const PRELUDE = `
io, package, require, dofile, loadfile, debug, string.dump = nil
os = { time = os.time, date = os.date, clock = os.clock, difftime = os.difftime }
local _load, _pcall, _xpcall, _resume, _error, pack, unpack = load, pcall, xpcall, coroutine.resume, error, table.pack, table.unpack
load = function(chunk, name, _, env) return _load(chunk, name, 't', env) end
local function guard(r) if not r[1] and __expired() then _error('script timed out', 0) end return unpack(r, 1, r.n) end
pcall = function(...) return guard(pack(_pcall(...))) end
xpcall = function(...) return guard(pack(_xpcall(...))) end
coroutine.resume = function(...) return guard(pack(_resume(...))) end
for name, f in pairs(__api) do _ENV[name] = function(...) return unpack(f(...):await()) end end
__api = nil
`;

/** A syntax error in `code` ("line N: ..."), or null. */
export async function checkLua(code) {
  const lua = await factory.createEngine({ enableProxy: false });
  try { lua.global.loadString(code, 'script'); return null; } catch (e) { return String(e?.message ?? e).split('\n')[0].replace(/\[string "script"\]:/g, 'line '); } finally { lua.global.close(); }
}

/**
 * Run Lua `code` with `api` (name -> async JS function, each result is spread into Lua return values) and `globals`
 * (plain data). Resolves when the script ends; rejects with its error, or "script timed out".
 * shortcut: the timeout can't interrupt one long C call (a huge string.rep/gsub); only admins write scripts.
 */
export async function runLua(code, api, globals = {}) {
  const lua = await factory.createEngine({ enableProxy: false, traceAllocations: true });
  try {
    lua.global.setMemoryMax(MEMORY_MAX);
    const deadline = Date.now() + SCRIPT_TIMEOUT_MS;
    lua.global.set('__expired', () => Date.now() > deadline);
    lua.global.set('__api', Object.fromEntries(Object.entries(api).map(([k, f]) => [k, async (...a) => {
      if (Date.now() > deadline) throw new Error('script timed out');
      const r = await f(...a);
      return r === undefined ? [] : Array.isArray(r) ? r : [r];
    }])));
    for (const [k, v] of Object.entries(globals)) if (v != null) lua.global.set(k, v); // null: wasmoon throws; unset is nil anyway
    lua.doStringSync(PRELUDE);
    const thread = lua.global.newThread();
    try {
      thread.loadString(code, 'script');
      await thread.run(0, { timeout: SCRIPT_TIMEOUT_MS });
    } catch (e) { // first line: no Lua stack traceback
      const msg = String(e?.message ?? e);
      throw new Error(/timeout|timed out/.test(msg) ? 'script timed out' : msg.split('\n')[0].replace(/\[string "script"\]:/g, 'line '));
    }
  } finally {
    lua.global.close();
  }
}
