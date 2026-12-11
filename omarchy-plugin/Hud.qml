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
  readonly property var root: host
  spacing: Style.space(12)

  Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  component Label: Text {
    textFormat: Text.PlainText
    font.family: Style.font.family
    font.pixelSize: Style.font.bodySmall
    color: Commons.Color.popups.text
    elide: Text.ElideRight
  }

  // Small caps-style section title with a hairline to the right.
  component SectionTitle: Item {
    id: section
    property string title: ""
    width: parent ? parent.width : 0
    implicitHeight: titleText.implicitHeight
    Label {
      id: titleText
      text: section.title.toUpperCase()
      color: Util.alpha(Commons.Color.popups.text, 0.55)
      font.pixelSize: Style.font.caption
      font.letterSpacing: 1.6
      font.bold: true
    }
    Rectangle {
      anchors.left: titleText.right
      anchors.leftMargin: Style.space(8)
      anchors.right: parent.right
      anchors.verticalCenter: titleText.verticalCenter
      height: 1
      color: Util.alpha(Commons.Color.popups.text, 0.12)
    }
  }

  component StatTile: Rectangle {
    id: tile
    property string caption: ""
    property int value: 0
    property color accentColor: Commons.Color.accent
    height: Style.space(52)
    radius: Style.space(3)
    color: Util.alpha(Commons.Color.popups.text, 0.04)
    border.width: 1
    border.color: Util.alpha(Commons.Color.popups.text, 0.12)

    // HUD accent: a short bright line across the top edge.
    Rectangle {
      anchors.top: parent.top
      anchors.left: parent.left
      anchors.leftMargin: Style.space(8)
      width: Style.space(18)
      height: 2
      color: tile.accentColor
    }
    Column {
      anchors.left: parent.left
      anchors.leftMargin: Style.space(8)
      anchors.verticalCenter: parent.verticalCenter
      spacing: Style.space(1)
      Label {
        text: Commons.I18n.formatNumber(tile.value)
        font.pixelSize: Style.font.heading
        font.bold: true
      }
      Label {
        text: tile.caption.toUpperCase()
        color: Util.alpha(Commons.Color.popups.text, 0.55)
        font.pixelSize: Style.font.caption
        font.letterSpacing: 1.2
      }
    }
  }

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
        color: root.tone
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
          visible: !root.offline
          text: root.offline ? "" : ("v" + root.guard.version + " · "
                + strings.t(root.guard.isRoot ? "hud.mode.root" : "hud.mode.user")
                + (root.guard.learning ? " · " + strings.t("hud.learning") : ""))
          color: root.dim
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
      color: Util.alpha(root.tone, 0.14)
      border.width: 1
      border.color: Util.alpha(root.tone, 0.7)
      Label {
        id: chipText
        anchors.centerIn: parent
        text: "● " + strings.t("status." + root.status).toUpperCase()
        color: root.tone
        font.pixelSize: Style.font.caption
        font.bold: true
        font.letterSpacing: 1.4
      }
    }
  }

  // offline / error message
  Column {
    visible: root.offline || root.status === "error"
    width: parent.width
    spacing: Style.space(4)
    Label {
      width: parent.width
      text: root.offline ? strings.t("offline.title") : strings.t("error.title")
      font.pixelSize: Style.font.body
      font.bold: true
    }
    Label {
      width: parent.width
      wrapMode: Text.Wrap
      maximumLineCount: 3
      text: root.offline ? strings.t("offline.hint") : root.guard.error
      color: root.dim
    }
  }

  // stats
  Row {
    id: stats
    visible: !root.offline
    width: parent.width
    spacing: Style.space(6)
    readonly property real tileWidth: (width - spacing * 3) / 4
    StatTile { width: stats.tileWidth; caption: strings.t("stat.sockets"); value: root.offline ? 0 : root.guard.stats.conns }
    StatTile { width: stats.tileWidth; caption: strings.t("stat.listeners"); value: root.offline ? 0 : root.guard.stats.listeners }
    StatTile { width: stats.tileWidth; caption: strings.t("stat.inbound"); value: root.offline ? 0 : root.guard.stats.inbound }
    StatTile {
      width: stats.tileWidth
      caption: strings.t("stat.alerts")
      value: root.offline ? 0 : root.guard.stats.alerts
      accentColor: value > 0 ? Commons.Color.urgent : Commons.Color.accent
    }
  }

  // threat meter: ten segments, coloured by how far up the scale they sit
  Column {
    visible: !root.offline
    width: parent.width
    spacing: Style.space(6)
    Item {
      width: parent.width
      height: meterTitle.implicitHeight
      SectionTitle { id: meterTitle; width: parent.width - meterScore.implicitWidth - Style.space(8); title: strings.t("hud.threatLevel") }
      Label {
        id: meterScore
        anchors.right: parent.right
        text: (root.offline ? 0 : Model.meterFill(root.guard.worstScore)) + "/10"
        color: root.offline ? root.dim : root.levelColor(root.guard.worstLevel)
        font.pixelSize: Style.font.caption
        font.bold: true
      }
    }
    Row {
      id: meter
      width: parent.width
      spacing: Style.space(3)
      readonly property int fill: root.offline ? 0 : Model.meterFill(root.guard.worstScore)
      Repeater {
        model: 10
        Rectangle {
          required property int index
          width: (meter.width - meter.spacing * 9) / 10
          height: Style.space(6)
          radius: 1
          color: index < meter.fill
            ? (index >= 5 ? Commons.Color.urgent : index >= 2 ? Commons.Color.warning : Commons.Color.accent)
            : root.faint
          Behavior on color { ColorAnimation { duration: Style.duration(180); easing.type: Easing.OutCubic } }
        }
      }
    }
  }

  // riskiest sockets
  Column {
    visible: !root.offline
    width: parent.width
    spacing: Style.space(6)
    SectionTitle { title: strings.t("hud.threats") }
    Label {
      visible: root.threatRows.length === 0
      text: root.glyphs.secure + "  " + strings.t("hud.noThreats")
      color: Commons.Color.accent
    }
    Repeater {
      model: root.threatRows
      Item {
        id: threat
        required property var modelData
        width: parent.width
        height: threatText.implicitHeight + Style.space(6)

        Rectangle {
          width: 3
          height: parent.height
          radius: 1
          color: root.levelColor(threat.modelData.level)
        }
        Label {
          id: scoreText
          x: Style.space(10)
          width: Style.space(22)
          anchors.verticalCenter: parent.verticalCenter
          text: String(threat.modelData.score)
          color: root.levelColor(threat.modelData.level)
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
            text: threat.modelData.proc + "  " + root.dirGlyphs[threat.modelData.dir] + " "
                  + threat.modelData.proto + " " + Model.peer(threat.modelData)
            font.bold: true
          }
          Label {
            width: parent.width
            text: threat.modelData.reasons
            color: root.dim
            font.pixelSize: Style.font.caption
          }
        }
      }
    }
  }

  // event timeline
  Column {
    visible: !root.offline
    width: parent.width
    spacing: Style.space(4)
    SectionTitle { title: strings.t("hud.events") }
    Label {
      visible: root.eventRows.length === 0
      text: strings.t("hud.noEvents")
      color: root.dim
    }
    Repeater {
      model: root.eventRows
      Row {
        id: ev
        required property var modelData
        width: parent.width
        spacing: Style.space(8)
        Label {
          text: new Date(ev.modelData.ts * 1000).toLocaleTimeString(Qt.locale(Commons.I18n.formatLocale), "HH:mm:ss")
          color: root.dim
          font.pixelSize: Style.font.caption
          anchors.verticalCenter: parent.verticalCenter
        }
        Label {
          width: Style.space(64)
          text: strings.t("kind." + ev.modelData.kind).toUpperCase()
          color: ev.modelData.kind === "ALERT" ? root.levelColor(ev.modelData.level) : root.dim
          font.pixelSize: Style.font.caption
          font.bold: ev.modelData.kind === "ALERT"
          font.letterSpacing: 0.8
          anchors.verticalCenter: parent.verticalCenter
        }
        Label {
          width: parent.width - x
          text: ev.modelData.process + "  " + root.dirGlyphs[ev.modelData.direction] + " " + Model.peer(ev.modelData)
          anchors.verticalCenter: parent.verticalCenter
        }
      }
    }
  }

  // footer
  Rectangle { width: parent.width; height: 1; color: root.faint }
  Item {
    width: parent.width
    height: Math.max(footerText.implicitHeight, liveButton.implicitHeight)
    Label {
      id: footerText
      anchors.left: parent.left
      anchors.right: liveButton.left
      anchors.rightMargin: Style.space(8)
      anchors.verticalCenter: parent.verticalCenter
      visible: !root.offline
      readonly property int ago: root.offline ? 0 : Model.secondsAgo(root.nowSec, root.guard.ts)
      text: root.offline ? "" : strings.tn("footer.updated", ago).arg(Commons.I18n.formatNumber(ago))
            + (root.guard.baselineSize > 0
               ? " · " + strings.tn("footer.baseline", root.guard.baselineSize).arg(Commons.I18n.formatNumber(root.guard.baselineSize))
               : "")
      color: root.dim
      font.pixelSize: Style.font.caption
    }
    Button {
      id: liveButton
      anchors.right: parent.right
      anchors.verticalCenter: parent.verticalCenter
      iconText: "\u{F018D}"    // md-console
      text: strings.t("action.live")
      foreground: root.fg
      fontFamily: root.family
      fontSize: Style.font.bodySmall
      bordered: true
      onClicked: {
        root.popupOpen = false
        root.bar.run("setsid uwsm-app -- xdg-terminal-exec --app-id=org.omarchy.terminal --title=SSGuard -e ssguard")
      }
    }
  }
}
