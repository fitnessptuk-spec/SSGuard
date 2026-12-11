import QtQuick
import Quickshell
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

// SSGuard bar widget: a shield that reflects the network threat status, and a
// HUD card with stats, a threat meter, the riskiest sockets and recent events.
// Data comes from the SSGuard daemon's state.json; every string in it may come
// from an intruder (process names, reasons), so all text here is PlainText.
BarWidget {
  id: root
  moduleName: "snax2.ssguard"
  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  // ───────────────────────── data ─────────────────────────
  // The root service writes /run/ssguard; a per-user instance writes to the
  // user's runtime dir. Whichever is fresher wins.
  readonly property string runtimeDir: Quickshell.env("XDG_RUNTIME_DIR") || ""
  WatchedFile { id: serviceFile; path: "/run/ssguard/state.json" }
  WatchedFile { id: userFile; path: root.runtimeDir !== "" ? root.runtimeDir + "/ssguard/state.json" : "" }

  readonly property var guard: Model.pickFreshest(Model.parseState(serviceFile.text),
                                                  Model.parseState(userFile.text))
  onGuardChanged: nowSec = Date.now() / 1000

  property real nowSec: Date.now() / 1000
  // Alerts from before the shell started count as seen.
  property real seenUntil: Date.now() / 1000
  property bool popupOpen: false

  readonly property string status: Model.status(guard, nowSec, seenUntil)
  readonly property bool offline: status === "offline"
  readonly property int unseenCount: Model.unseenAlerts(guard, seenUntil).length
  readonly property var threatRows: Model.threats(guard, 4)
  readonly property var eventRows: Model.recentEvents(guard, 5)

  function close() { popupOpen = false }
  function acknowledge() { seenUntil = Math.max(seenUntil, Model.latestEventTs(guard)) }
  // Closing the card marks everything in it as seen.
  onPopupOpenChanged: if (!popupOpen) acknowledge()

  // Ticks the clock for staleness and "updated … ago"; while the daemon is
  // offline it also rereads, so a starting daemon is noticed.
  Timer {
    interval: 5000
    running: true
    repeat: true
    onTriggered: {
      root.nowSec = Date.now() / 1000
      if (root.offline) {
        serviceFile.reread()
        if (userFile.path !== "") userFile.reread()
      }
    }
  }

  // ───────────────────────── look ─────────────────────────
  readonly property color fg: Commons.Color.popups.text
  readonly property color dim: Util.alpha(fg, 0.55)
  readonly property color faint: Util.alpha(fg, 0.12)
  readonly property string family: root.bar ? root.bar.fontFamily : Style.font.family

  function levelColor(level) {
    if (level === "CRITICAL") return Commons.Color.urgent
    if (level === "WARN") return Commons.Color.warning
    return Commons.Color.accent
  }

  function statusColor(name) {
    if (name === "critical" || name === "error") return Commons.Color.urgent
    if (name === "warning") return Commons.Color.warning
    if (name === "offline") return root.dim
    return Commons.Color.accent
  }

  readonly property color tone: statusColor(status)

  readonly property var glyphs: ({
    secure: "\u{F0565}",     // md-shield_check
    learning: "\u{F11A2}",   // md-shield_sync
    warning: "\u{F0ECC}",    // md-shield_alert
    critical: "\u{F0ECC}",   // md-shield_alert
    error: "\u{F0ADC}",      // md-shield_remove
    offline: "\u{F099C}"     // md-shield_off_outline
  })
  readonly property var dirGlyphs: ({
    in: "\u{F072E}",         // md-arrow_down_bold
    out: "\u{F0737}",        // md-arrow_up_bold
    listen: "\u{F07C5}"      // md-ear_hearing
  })

  // ───────────────────────── bar ─────────────────────────
  WidgetButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    text: root.glyphs[root.status] + (root.unseenCount > 0 ? " " + Commons.I18n.formatNumber(root.unseenCount) : "")
    active: root.status === "critical" || root.status === "error"
    foreground: root.status === "warning" ? Commons.Color.warning
              : (root.bar ? root.bar.barForeground : Commons.Color.foreground)
    dimmed: root.offline
    tooltipText: root.offline ? strings.t("tooltip.offline")
               : root.unseenCount > 0 ? strings.tn("tooltip.unseen", root.unseenCount).arg(Commons.I18n.formatNumber(root.unseenCount))
               : strings.t("tooltip.summary")
                   .arg(strings.t("status." + root.status))
                   .arg(Commons.I18n.formatNumber(root.guard.stats.conns))
                   .arg(Commons.I18n.formatNumber(root.guard.stats.listeners))
    // left: open the HUD · right: mark alerts as seen
    onPressed: function(mouseButton) {
      if (mouseButton === Qt.RightButton) root.acknowledge()
      else root.popupOpen = !root.popupOpen
    }
  }

  // ───────────────────────── HUD ─────────────────────────
  PopupCard {
    id: popup
    anchorItem: root
    bar: root.bar
    owner: root
    open: root.popupOpen
    borderColor: root.tone
    contentWidth: popup.fittedContentWidth(Style.space(400))
    contentHeight: popup.fittedContentHeight(hud.implicitHeight)

    Hud {
      id: hud
      host: root
      width: parent.width
    }
  }
}
