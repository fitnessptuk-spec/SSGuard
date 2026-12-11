pragma ComponentBehavior: Bound

import QtQuick
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

// The HUD card's content. Everything it shows comes from `host` (the bar
// widget): parsed state, status and colours. Every string from the daemon is
// untrusted, so all text goes through Label (PlainText).
Column {
  id: hud
  required property var host
  spacing: Style.space(12)

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  // header: radar · SSGUARD · status chip
  Item {
    width: parent.width
    height: Math.max(brand.implicitHeight, chip.height)

    Row {
      id: brand
      anchors.verticalCenter: parent.verticalCenter
      spacing: Style.space(8)
      Label {
        anchors.verticalCenter: parent.verticalCenter
        text: "\u{F0437}"     // md-radar
        color: hud.host.tone
        font.pixelSize: Style.font.iconLarge
      }
      Column {
        anchors.verticalCenter: parent.verticalCenter
        Label {
          text: "SSGUARD"
          font.pixelSize: Style.font.title
          font.bold: true
          font.letterSpacing: 3
        }
        Label {
          visible: !hud.host.offline
          text: hud.host.offline ? "" : ("v" + hud.host.guard.version + " · "
                + strings.t(hud.host.guard.isRoot ? "hud.mode.root" : "hud.mode.user")
                + (hud.host.guard.learning ? " · " + strings.t("hud.learning") : ""))
          color: hud.host.dim
          font.pixelSize: Style.font.caption
        }
      }
    }

    Rectangle {
      id: chip
      anchors.right: parent.right
      anchors.verticalCenter: parent.verticalCenter
      width: chipText.implicitWidth + Style.space(16)
      height: chipText.implicitHeight + Style.space(6)
      radius: height / 2
      color: Util.alpha(hud.host.tone, 0.14)
      border.width: 1
      border.color: Util.alpha(hud.host.tone, 0.7)
      Label {
        id: chipText
        anchors.centerIn: parent
        text: "● " + strings.t("status." + hud.host.status).toUpperCase()
        color: hud.host.tone
        font.pixelSize: Style.font.caption
        font.bold: true
        font.letterSpacing: 1.4
      }
    }
  }

  // offline / error message
  Column {
    visible: hud.host.offline || hud.host.status === "error"
    width: parent.width
    spacing: Style.space(4)
    Label {
      width: parent.width
      text: hud.host.offline ? strings.t("offline.title") : strings.t("error.title")
      font.pixelSize: Style.font.body
      font.bold: true
    }
    Label {
      width: parent.width
      wrapMode: Text.Wrap
      maximumLineCount: 3
      text: hud.host.offline ? strings.t("offline.hint") : hud.host.guard.error
      color: hud.host.dim
    }
  }

  // stats
  Row {
    id: stats
    visible: !hud.host.offline
    width: parent.width
    spacing: Style.space(6)
    readonly property real tileWidth: (width - spacing * 3) / 4
    StatTile { width: stats.tileWidth; caption: strings.t("stat.sockets"); value: hud.host.offline ? 0 : hud.host.guard.stats.conns }
    StatTile { width: stats.tileWidth; caption: strings.t("stat.listeners"); value: hud.host.offline ? 0 : hud.host.guard.stats.listeners }
    StatTile { width: stats.tileWidth; caption: strings.t("stat.inbound"); value: hud.host.offline ? 0 : hud.host.guard.stats.inbound }
    StatTile {
      width: stats.tileWidth
      caption: strings.t("stat.alerts")
      value: hud.host.offline ? 0 : hud.host.guard.stats.alerts
      accentColor: value > 0 ? Commons.Color.urgent : Commons.Color.accent
    }
  }

  // threat meter: ten segments, coloured by how far up the scale they sit
  Column {
    visible: !hud.host.offline
    width: parent.width
    spacing: Style.space(6)
    Item {
      width: parent.width
      height: meterTitle.implicitHeight
      SectionTitle { id: meterTitle; width: parent.width - meterScore.implicitWidth - Style.space(8); title: strings.t("hud.threatLevel") }
      Label {
        id: meterScore
        anchors.right: parent.right
        text: (hud.host.offline ? 0 : Model.meterFill(hud.host.guard.worstScore)) + "/10"
        color: hud.host.offline ? hud.host.dim : hud.host.levelColor(hud.host.guard.worstLevel)
        font.pixelSize: Style.font.caption
        font.bold: true
      }
    }
    Row {
      id: meter
      width: parent.width
      spacing: Style.space(3)
      readonly property int fill: hud.host.offline ? 0 : Model.meterFill(hud.host.guard.worstScore)
      Repeater {
        model: 10
        Rectangle {
          required property int index
          width: (meter.width - meter.spacing * 9) / 10
          height: Style.space(6)
          radius: 1
          color: index < meter.fill
            ? (index >= 5 ? Commons.Color.urgent : index >= 2 ? Commons.Color.warning : Commons.Color.accent)
            : hud.host.faint
          Behavior on color { ColorAnimation { duration: Style.duration(180); easing.type: Easing.OutCubic } }
        }
      }
    }
  }

  // riskiest sockets
  Column {
    visible: !hud.host.offline
    width: parent.width
    spacing: Style.space(6)
    SectionTitle { title: strings.t("hud.threats") }
    Label {
      visible: hud.host.threatRows.length === 0
      text: hud.host.glyphs.secure + "  " + strings.t("hud.noThreats")
      color: Commons.Color.accent
    }
    Repeater {
      model: hud.host.threatRows
      Item {
        id: threat
        required property var modelData
        width: parent.width
        height: threatText.implicitHeight + Style.space(6)

        Rectangle {
          width: 3
          height: parent.height
          radius: 1
          color: hud.host.levelColor(threat.modelData.level)
        }
        Label {
          id: scoreText
          x: Style.space(10)
          width: Style.space(22)
          anchors.verticalCenter: parent.verticalCenter
          text: String(threat.modelData.score)
          color: hud.host.levelColor(threat.modelData.level)
          font.pixelSize: Style.font.title
          font.bold: true
          horizontalAlignment: Text.AlignHCenter
        }
        Column {
          id: threatText
          anchors.left: scoreText.right
          anchors.leftMargin: Style.space(8)
          anchors.right: parent.right
          anchors.verticalCenter: parent.verticalCenter
          Label {
            width: parent.width
            text: threat.modelData.proc + "  " + hud.host.dirGlyphs[threat.modelData.dir] + " "
                  + threat.modelData.proto + " " + Model.peer(threat.modelData)
            font.bold: true
          }
          Label {
            width: parent.width
            text: threat.modelData.reasons
            color: hud.host.dim
            font.pixelSize: Style.font.caption
          }
        }
      }
    }
  }

  // event timeline
  Column {
    visible: !hud.host.offline
    width: parent.width
    spacing: Style.space(4)
    SectionTitle { title: strings.t("hud.events") }
    Label {
      visible: hud.host.eventRows.length === 0
      text: strings.t("hud.noEvents")
      color: hud.host.dim
    }
    Repeater {
      model: hud.host.eventRows
      Row {
        id: ev
        required property var modelData
        width: parent.width
        spacing: Style.space(8)
        Label {
          text: new Date(ev.modelData.ts * 1000).toLocaleTimeString(Qt.locale(Commons.I18n.formatLocale), "HH:mm:ss")
          color: hud.host.dim
          font.pixelSize: Style.font.caption
          anchors.verticalCenter: parent.verticalCenter
        }
        Label {
          width: Style.space(64)
          text: strings.t("kind." + ev.modelData.kind).toUpperCase()
          color: ev.modelData.kind === "ALERT" ? hud.host.levelColor(ev.modelData.level) : hud.host.dim
          font.pixelSize: Style.font.caption
          font.bold: ev.modelData.kind === "ALERT"
          font.letterSpacing: 0.8
          anchors.verticalCenter: parent.verticalCenter
        }
        Label {
          width: parent.width - x
          text: ev.modelData.process + "  " + hud.host.dirGlyphs[ev.modelData.direction] + " " + Model.peer(ev.modelData)
          anchors.verticalCenter: parent.verticalCenter
        }
      }
    }
  }

  // footer
  Rectangle { width: parent.width; height: 1; color: hud.host.faint }
  Label {
    id: footerText
    width: parent.width
    visible: !hud.host.offline
    readonly property int ago: hud.host.offline ? 0 : Model.secondsAgo(hud.host.nowSec, hud.host.guard.ts)
    text: hud.host.offline ? "" : strings.tn("footer.updated", ago).arg(Commons.I18n.formatNumber(ago))
          + (hud.host.guard.baselineSize > 0
             ? " · " + strings.tn("footer.baseline", hud.host.guard.baselineSize).arg(Commons.I18n.formatNumber(hud.host.guard.baselineSize))
             : "")
    color: hud.host.dim
    font.pixelSize: Style.font.caption
  }
  Row {
    anchors.right: parent.right
    spacing: Style.space(6)
    Button {
      iconText: "\u{F018D}"    // md-console
      text: strings.t("action.live")
      tooltipText: strings.t("action.liveHint")
      foreground: hud.host.fg
      fontFamily: hud.host.family
      fontSize: Style.font.bodySmall
      bordered: true
      onClicked: {
        hud.host.popupOpen = false
        hud.host.bar.run("setsid uwsm-app -- xdg-terminal-exec --app-id=org.omarchy.terminal --title=SSGuard -e ssguard")
      }
    }
    Button {
      iconText: "\u{F0437}"    // md-radar
      text: strings.t("action.console")
      tooltipText: strings.t("action.consoleHint")
      foreground: hud.host.fg
      accent: hud.host.tone
      fontFamily: hud.host.family
      fontSize: Style.font.bodySmall
      bordered: true
      onClicked: hud.host.openConsole()
    }
  }
}
