# SSGuard for the Omarchy bar

A shield on the bar that shows your machine's network threat status, and a HUD
card with live stats, a threat meter, the riskiest sockets and recent events.
It reads the state that the SSGuard daemon writes. The widget never looks at the
network itself.

| Shield | Meaning |
|---|---|
| shield with a check | secure, nothing above INFO |
| shield with a sync arrow | learning mode (`--learn`) |
| yellow shield `!` + number | warning / new alerts you haven't looked at |
| red shield `!` + number | threat detected |
| crossed-out shield, dimmed | the daemon isn't running |

**Left click** opens the HUD (closing it marks the alerts as seen), **right click**
marks the alerts as seen without opening it. **Live view** opens `ssguard` in a
terminal.

## Install

The widget needs the daemon. Run it as the systemd service, so you see every user's
processes:

```bash
make service        # the daemon (asks for sudo)
make plugin         # copy the widget to ~/.config/omarchy/plugins/snax2.ssguard and put it on the bar
```

Run `make plugin` again after changing the widget: the bar reloads it as soon as the
copy lands. `make plugin-remove` takes the widget off again. Omarchy won't load a
plugin folder that is a symlink, so the widget is always copied.

## Where the data comes from

The widget watches `/run/ssguard/state.json` (the root service) and
`$XDG_RUNTIME_DIR/ssguard/state.json` (an `ssguard` you run yourself), and shows
whichever one is newer. A file that stops updating is treated as offline after
`max(15 s, 6 × interval)`.

Everything in that file is treated as untrusted. Process names and reasons come from
the programs being watched, which means they can come from an intruder. `Model.js`
type-checks and clamps every field, strips control characters, limits lengths and
caps the lists. The QML renders all text with `Text.PlainText`, so a process called
`<img src=…>` shows up as exactly that and is never interpreted as markup.

## Languages

English, with a Polish translation (`i18n/pl.json`). The widget follows the language
picked in Omarchy. To add a language, add `i18n/<code>.json` with the same keys.
Threat reasons come from the daemon and stay in English.

## Tests

```bash
node --test tests/plugin     # from the repository root; also part of `make test`
```
