# Onyx

A moderation bot for [Fluxer](https://fluxer.app) with a web UI: warnings, timeouts, kicks and (temporary) bans with undo, AutoMod,
tickets, Join to Create voice channels, reaction roles, anti-nuke, welcome messages and automatic roles, member reports, reminders, a log of deleted and edited messages, joins and leaves, a malware scan for linked repos and files, and custom
commands in Lua.

## Run it

Needs Node.js 22 or newer.

```sh
npm ci
npm start
```

The first start prints the web UI's password and stores it in `config.json`. Open `http://localhost:16687`, log in,
and paste your bot token under Settings › General. Everything else is set up in the web UI.

- The web UI listens on every interface over plain HTTP. Set `HOST=127.0.0.1` and put it behind an HTTPS proxy
  (`nginx-onyx.conf` is an example) before exposing it; `PORT` changes the port.
- `config.json` and the other `*.json` files next to the code hold your token and your communities' data. Keep them private.
- The malware scan is optional and uses `git`, ClamAV (`clamd`) and YARA when they are installed; `yara-update.sh` builds its rules.

`ONYX_FOR_DUMMIES.md` is a guide for moderators. `npm test` runs the tests.

## License

[ISC](LICENSE)
