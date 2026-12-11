# SSGuard for Omarchy

A shield on the bar that shows your machine's network threat status, a HUD card with
live stats, and a full-screen network console. All of it reads the state that the
SSGuard daemon writes. The plugin never looks at the network itself.

## The shield

| Shield | Meaning |
|---|---|
| shield with a check | secure, nothing above INFO |
| shield with a sync arrow | learning mode (`--learn`) |
| yellow shield `!` + number | warning / new alerts you haven't looked at |
| red shield `!` + number | threat detected |
| crossed-out shield, dimmed | the daemon isn't running |

On a vertical bar (left or right) the count sits under the shield instead of beside it.

**Left click** opens the HUD (closing it marks the alerts as seen), **right click**
marks the alerts as seen without opening it. The HUD's **Console** button opens the
console, and **Live view** opens `ssguard` in a terminal.

## The console — `Super + Ctrl + G`

Every socket the daemon reports, in a full-screen table:

| Key | |
|---|---|
| `↑` `↓` `PgUp` `PgDn` `Home` `End` | select a socket; the pane below explains it |
| `Tab` / `Shift+Tab` | switch view: All · Threats · Inbound · Listening · Outbound |
| type | filter by process, address, port or reason (`Backspace`, `Ctrl+U` to clear) |
| `Esc` | clear the filter, then close |

The detail pane shows the score, the endpoints, every reason, whether the socket is
whitelisted (`✓`) or a known pattern from the baseline (`≈`), and that pattern.
The sidebar shows the stats, the threat meter and the last 20 events. The selection
stays on the same socket when the table refreshes.

## Install

The repository root is the plugin folder (it holds `manifest.json`), so Omarchy can
install it straight from git:

```bash
omarchy plugin add https://github.com/fitnessptuk-spec/SSGuard.git --enable
cd ~/.config/omarchy/plugins/snax2.ssguard
make service        # the daemon, as a systemd service (asks for sudo)
```

From a checkout instead: `make service && make plugin`. `make plugin` copies the
manifest and this folder to `~/.config/omarchy/plugins/snax2.ssguard` and puts the
widget on the bar. Omarchy won't load a plugin folder that is a symlink, so the plugin
is always copied. `make plugin-remove` takes it off again.

The hotkey goes in `~/.config/hypr/bindings.lua`:

```lua
o.bind("SUPER + CTRL + G", "SSGuard console", { panel = "snax2.ssguard" })
```

Without a binding the console opens with `omarchy-shell shell toggle snax2.ssguard`, or
with the HUD's Console button.

To update: `omarchy plugin update snax2.ssguard`, then run `make service` again in the
plugin folder so the daemon is updated too.

## Where the data comes from

The plugin watches `/run/ssguard/state.json` (the root service) and
`$XDG_RUNTIME_DIR/ssguard/state.json` (an `ssguard` you run yourself), and shows
whichever is newer. A file that stops updating counts as offline after
`max(15 s, 6 × interval)`.

Everything in that file is treated as untrusted. Process names and reasons come from
the programs being watched, which means they can come from an intruder. `Model.js`
type-checks and clamps every field, strips control characters, limits lengths and caps
the lists. All text is rendered with `Text.PlainText` (`Label.qml`), so a process called
`<img src=…>` shows up as exactly that and is never interpreted as markup.

## Files

| File | |
|---|---|
| `BarWidget.qml` | the shield and the HUD card |
| `Hud.qml` | the HUD card's content |
| `Console.qml` | the console's full-screen overlay window and keyboard |
| `ConsoleView.qml` | the console's content, views, filter and selection |
| `GuardState.qml` | reads and validates the daemon's state (shared) |
| `Model.js` | pure logic: parsing, validation, status, views, filtering |
| `Label.qml`, `SectionTitle.qml`, `StatTile.qml` | shared pieces of the look |
| `i18n/` | strings: English, Polish |

## Languages

English, with a Polish translation (`i18n/pl.json`). The plugin follows the language
picked in Omarchy. To add a language, add `i18n/<code>.json` with the same keys. Threat
reasons come from the daemon and stay in English.

## Tests

```bash
node --test tests/plugin     # from the repository root; also part of `make test`
make lint                    # qmllint against the installed Omarchy shell (Qt 6.12)
```
