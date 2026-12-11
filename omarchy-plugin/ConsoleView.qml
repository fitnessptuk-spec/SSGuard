pragma ComponentBehavior: Bound

import QtQuick
import qs.Commons
import qs.Commons as Commons
import "Model.js" as Model

// The full-screen console's content: every socket the daemon reports, in a
// filterable table with views, a detail pane for the selected socket, live
// stats, the threat meter and the event timeline.
//
// Console.qml puts this in an overlay window and forwards keys to handleKey().
// Every string from the daemon is untrusted, so all text goes through Label
// (PlainText).
Item {
  id: cv

  signal dismissRequested()

  // ───────────────────────── state ─────────────────────────
  GuardState { id: source }
  property alias fixture: source.fixture

  readonly property var guard: source.guard
  readonly property real nowSec: source.nowSec
  readonly property bool offline: source.offline
  // The console shows the live table; unseen-alert tracking belongs to the bar.
  readonly property string status: Model.status(guard, nowSec, Number.MAX_VALUE)

  property string view: "all"
  property string query: ""
  property string selectedKey: ""

  readonly property var rows: Model.viewRows(guard, view, query)
  readonly property var counts: Model.viewCounts(guard)
  readonly property int selectedIndex: {
    var i = Model.indexOfKey(rows, selectedKey)
    return i >= 0 ? i : 0
  }
  readonly property var selected: rows.length > 0 ? rows[selectedIndex] : null
  readonly property var events: Model.recentEvents(guard, 20)

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  function reset() {
    query = ""
    selectedKey = ""
    table.positionViewAtBeginning()
  }

  function setView(name) {
    view = name
    selectedKey = ""
    table.positionViewAtBeginning()
  }

  function select(index) {
    if (rows.length === 0) return
    var i = Model.clampIndex(index, rows.length)
    selectedKey = Model.rowKey(rows[i])
    table.positionViewAtIndex(i, ListView.Contain)
  }

  function setQuery(text) {
    query = text
    selectedKey = ""
    table.positionViewAtBeginning()
  }

  // Returns true when the key was used.
  function handleKey(event) {
    var page = Math.max(1, Math.floor(table.height / cv.rowHeight) - 1)
    if (event.key === Qt.Key_Escape) {
      if (query !== "") setQuery("")
      else dismissRequested()
    } else if (event.key === Qt.Key_Backtab || (event.key === Qt.Key_Tab && (event.modifiers & Qt.ShiftModifier))) {
      setView(Model.nextView(view, -1))
    } else if (event.key === Qt.Key_Tab) {
      setView(Model.nextView(view, 1))
    } else if (Util.editsFilter(event, query)) {
      setQuery(Util.editedFilter(event, query))
    } else if (event.key === Qt.Key_Up) {
      select(selectedIndex - 1)
    } else if (event.key === Qt.Key_Down) {
      select(selectedIndex + 1)
    } else if (event.key === Qt.Key_PageUp) {
      select(selectedIndex - page)
    } else if (event.key === Qt.Key_PageDown) {
      select(selectedIndex + page)
    } else if (event.key === Qt.Key_Home && query === "") {
      select(0)
    } else if (event.key === Qt.Key_End && query === "") {
      select(rows.length - 1)
    } else if (event.text && event.text.length === 1 && event.text.charCodeAt(0) >= 32
               && event.text.charCodeAt(0) !== 127
               && !(event.modifiers & (Qt.ControlModifier | Qt.AltModifier | Qt.MetaModifier))) {
      setQuery(query + event.text)
    } else {
      return false
    }
    return true
  }

  // ───────────────────────── look ─────────────────────────
  readonly property color fg: Commons.Color.popups.text
  readonly property color dim: Util.alpha(fg, 0.55)
  readonly property color faint: Util.alpha(fg, 0.12)
  readonly property color tone: statusColor(status)
  readonly property int gap: Style.space(16)
  readonly property int rowHeight: Style.space(28)
  readonly property int sidebarWidth: Style.space(320)

  function levelColor(level) {
    if (level === "CRITICAL") return Commons.Color.urgent
    if (level === "WARN") return Commons.Color.warning
    return Commons.Color.accent
  }

  function statusColor(name) {
    if (name === "critical" || name === "error") return Commons.Color.urgent
    if (name === "warning") return Commons.Color.warning
    if (name === "offline") return cv.dim
    return Commons.Color.accent
  }

  readonly property var dirGlyphs: ({
    in: "\u{F072E}",         // md-arrow_down_bold
    out: "\u{F0737}",        // md-arrow_up_bold
    listen: "\u{F07C5}"      // md-ear_hearing
  })

  // table columns (the reasons column takes what is left)
  readonly property var columns: [
    { key: "score", width: Style.space(52) },
    { key: "proto", width: Style.space(52) },
    { key: "local", width: Style.space(200) },
    { key: "remote", width: Style.space(220) },
    { key: "dir", width: Style.space(110) },
    { key: "process", width: Style.space(190) },
    { key: "reasons", width: -1 }
  ]
  function columnX(i) {
    var x = Style.space(12)
    for (let k = 0; k < i; k++) x += columns[k].width
    return x
  }

  // ───────────────────────── layout ─────────────────────────
  // header: radar · SSGUARD NETWORK CONSOLE · status · meta
  Item {
    id: header
    anchors.left: parent.left
    anchors.right: parent.right
    anchors.top: parent.top
    height: Math.max(brand.implicitHeight, meta.implicitHeight)

    Row {
      id: brand
      spacing: Style.space(12)
      anchors.verticalCenter: parent.verticalCenter
      Label {
        anchors.verticalCenter: parent.verticalCenter
        text: "\u{F0437}"     // md-radar
        color: cv.tone
        font.pixelSize: Style.font.displayLarge
      }
      Column {
        anchors.verticalCenter: parent.verticalCenter
        Row {
          spacing: Style.space(10)
          Label {
            text: "SSGUARD"
            font.pixelSize: Style.font.display
            font.bold: true
            font.letterSpacing: 5
          }
          Label {
            anchors.verticalCenter: parent.verticalCenter
            text: strings.t("console.title").toUpperCase()
            color: cv.dim
            font.pixelSize: Style.font.title
            font.letterSpacing: 3
          }
        }
        Label {
          visible: !cv.offline
          text: cv.offline ? "" : ("v" + cv.guard.version + " · "
                + strings.t(cv.guard.isRoot ? "hud.mode.root" : "hud.mode.user")
                + (cv.guard.learning ? " · " + strings.t("hud.learning") : ""))
          color: cv.dim
          font.pixelSize: Style.font.bodySmall
        }
      }
    }

    Row {
      id: meta
      anchors.right: parent.right
      anchors.verticalCenter: parent.verticalCenter
      spacing: Style.space(14)
      Label {
        anchors.verticalCenter: parent.verticalCenter
        visible: !cv.offline
        readonly property int ago: cv.offline ? 0 : Model.secondsAgo(cv.nowSec, cv.guard.ts)
        text: strings.tn("footer.updated", ago).arg(Commons.I18n.formatNumber(ago))
        color: cv.dim
        font.pixelSize: Style.font.bodySmall
      }
      Rectangle {
        anchors.verticalCenter: parent.verticalCenter
        width: chipText.implicitWidth + Style.space(20)
        height: chipText.implicitHeight + Style.space(8)
        radius: height / 2
        color: Util.alpha(cv.tone, 0.14)
        border.width: 1
        border.color: Util.alpha(cv.tone, 0.7)
        Label {
          id: chipText
          anchors.centerIn: parent
          text: "● " + strings.t("status." + cv.status).toUpperCase()
          color: cv.tone
          font.pixelSize: Style.font.bodySmall
          font.bold: true
          font.letterSpacing: 1.6
        }
      }
      Rectangle {
        anchors.verticalCenter: parent.verticalCenter
        width: escText.implicitWidth + Style.space(12)
        height: escText.implicitHeight + Style.space(6)
        radius: Style.space(3)
        color: "transparent"
        border.width: 1
        border.color: cv.faint
        Label { id: escText; anchors.centerIn: parent; text: "ESC"; color: cv.dim; font.pixelSize: Style.font.caption }
        MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: cv.dismissRequested() }
      }
    }
  }

  Rectangle {
    id: headerRule
    anchors.top: header.bottom
    anchors.topMargin: cv.gap
    anchors.left: parent.left
    anchors.right: parent.right
    height: 1
    color: cv.faint
  }

  // ───────────────────────── sidebar ─────────────────────────
  Column {
    id: sidebar
    anchors.top: headerRule.bottom
    anchors.topMargin: cv.gap
    anchors.left: parent.left
    anchors.bottom: hints.top
    anchors.bottomMargin: cv.gap
    width: cv.sidebarWidth
    spacing: Style.space(14)

    Grid {
      id: stats
      columns: 2
      spacing: Style.space(6)
      width: parent.width
      readonly property real tileWidth: (width - spacing) / 2
      StatTile { width: stats.tileWidth; caption: strings.t("stat.sockets"); value: cv.offline ? 0 : cv.guard.stats.conns }
      StatTile { width: stats.tileWidth; caption: strings.t("stat.listeners"); value: cv.offline ? 0 : cv.guard.stats.listeners }
      StatTile { width: stats.tileWidth; caption: strings.t("stat.inbound"); value: cv.offline ? 0 : cv.guard.stats.inbound }
      StatTile {
        width: stats.tileWidth
        caption: strings.t("stat.alerts")
        value: cv.offline ? 0 : cv.guard.stats.alerts
        accentColor: value > 0 ? Commons.Color.urgent : Commons.Color.accent
      }
    }

    Column {
      width: parent.width
      spacing: Style.space(6)
      Item {
        width: parent.width
        height: meterTitle.implicitHeight
        SectionTitle { id: meterTitle; width: parent.width - meterScore.implicitWidth - Style.space(8); title: strings.t("hud.threatLevel") }
        Label {
          id: meterScore
          anchors.right: parent.right
          text: (cv.offline ? 0 : Model.meterFill(cv.guard.worstScore)) + "/10"
          color: cv.offline ? cv.dim : cv.levelColor(cv.guard.worstLevel)
          font.pixelSize: Style.font.caption
          font.bold: true
        }
      }
      Row {
        id: meter
        width: parent.width
        spacing: Style.space(3)
        readonly property int fill: cv.offline ? 0 : Model.meterFill(cv.guard.worstScore)
        Repeater {
          model: 10
          Rectangle {
            required property int index
            width: (meter.width - meter.spacing * 9) / 10
            height: Style.space(8)
            radius: 1
            color: index < meter.fill
              ? (index >= 5 ? Commons.Color.urgent : index >= 2 ? Commons.Color.warning : Commons.Color.accent)
              : cv.faint
          }
        }
      }
    }

    SectionTitle { id: eventsTitle; title: strings.t("hud.events") }

    ListView {
      id: eventList
      width: parent.width
      height: sidebar.height - y
      clip: true
      spacing: Style.space(8)
      boundsBehavior: Flickable.StopAtBounds
      model: cv.events

      Label {
        visible: eventList.count === 0
        text: cv.offline ? "" : strings.t("hud.noEvents")
        color: cv.dim
      }

      delegate: Row {
        id: ev
        required property var modelData
        width: eventList.width
        spacing: Style.space(10)
        Rectangle {
          width: 2
          height: evText.implicitHeight
          color: ev.modelData.kind === "ALERT" ? cv.levelColor(ev.modelData.level) : cv.faint
        }
        Column {
          id: evText
          width: parent.width - Style.space(12)
          Row {
            spacing: Style.space(8)
            Label {
              text: new Date(ev.modelData.ts * 1000).toLocaleTimeString(Qt.locale(Commons.I18n.formatLocale), "HH:mm:ss")
              color: cv.dim
              font.pixelSize: Style.font.caption
            }
            Label {
              text: strings.t("kind." + ev.modelData.kind).toUpperCase()
              color: ev.modelData.kind === "ALERT" ? cv.levelColor(ev.modelData.level) : cv.dim
              font.pixelSize: Style.font.caption
              font.bold: ev.modelData.kind === "ALERT"
              font.letterSpacing: 0.8
            }
          }
          Label {
            width: parent.width
            text: ev.modelData.process + "  " + cv.dirGlyphs[ev.modelData.direction] + " " + Model.peer(ev.modelData)
          }
          Label {
            width: parent.width
            visible: text !== ""
            text: ev.modelData.reasons.length > 0 ? ev.modelData.reasons[0] : ""
            color: cv.dim
            font.pixelSize: Style.font.caption
          }
        }
      }
    }
  }

  Rectangle {
    id: divider
    anchors.top: headerRule.bottom
    anchors.topMargin: cv.gap
    anchors.bottom: hints.top
    anchors.bottomMargin: cv.gap
    anchors.left: sidebar.right
    anchors.leftMargin: cv.gap
    width: 1
    color: cv.faint
  }

  // ───────────────────────── main ─────────────────────────
  Item {
    id: main
    anchors.top: headerRule.bottom
    anchors.topMargin: cv.gap
    anchors.left: divider.right
    anchors.leftMargin: cv.gap
    anchors.right: parent.right
    anchors.bottom: hints.top
    anchors.bottomMargin: cv.gap

    // views
    Row {
      id: tabs
      spacing: Style.space(6)
      Repeater {
        model: Model.VIEWS
        Rectangle {
          id: tab
          required property string modelData
          readonly property bool current: cv.view === modelData
          width: tabText.implicitWidth + Style.space(22)
          height: tabText.implicitHeight + Style.space(10)
          radius: Style.space(3)
          color: current ? Util.alpha(cv.tone, 0.16) : "transparent"
          border.width: 1
          border.color: current ? Util.alpha(cv.tone, 0.8) : cv.faint
          Label {
            id: tabText
            anchors.centerIn: parent
            text: strings.t("view." + tab.modelData).toUpperCase() + "  " + Commons.I18n.formatNumber(cv.counts[tab.modelData])
            color: tab.current ? cv.tone : cv.dim
            font.pixelSize: Style.font.caption
            font.bold: tab.current
            font.letterSpacing: 1.2
          }
          MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: cv.setView(tab.modelData) }
        }
      }
    }

    // filter
    Rectangle {
      id: filterBox
      anchors.right: parent.right
      anchors.verticalCenter: tabs.verticalCenter
      width: Math.min(Style.space(320), parent.width - tabs.width - Style.space(16))
      height: tabs.height
      radius: Style.space(3)
      color: Util.alpha(cv.fg, 0.04)
      border.width: 1
      border.color: cv.query !== "" ? Util.alpha(cv.tone, 0.8) : cv.faint
      Label {
        anchors.left: parent.left
        anchors.leftMargin: Style.space(10)
        anchors.right: parent.right
        anchors.rightMargin: Style.space(10)
        anchors.verticalCenter: parent.verticalCenter
        text: "\u{F0349}  " + (cv.query !== "" ? cv.query + "▏" : strings.t("console.filter"))   // md-magnify
        color: cv.query !== "" ? cv.fg : cv.dim
      }
    }

    // column headings
    Item {
      id: headings
      anchors.top: tabs.bottom
      anchors.topMargin: Style.space(14)
      anchors.left: parent.left
      anchors.right: parent.right
      height: Style.space(22)
      Repeater {
        model: cv.columns.length
        Label {
          required property int index
          x: cv.columnX(index)
          width: cv.columns[index].width > 0 ? cv.columns[index].width - Style.space(8) : headings.width - x
          anchors.verticalCenter: parent.verticalCenter
          text: strings.t("col." + cv.columns[index].key).toUpperCase()
          color: cv.dim
          font.pixelSize: Style.font.caption
          font.bold: true
          font.letterSpacing: 1.4
        }
      }
      Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: cv.faint }
    }

    // the table
    ListView {
      id: table
      anchors.top: headings.bottom
      anchors.topMargin: Style.space(4)
      anchors.left: parent.left
      anchors.right: parent.right
      anchors.bottom: details.top
      anchors.bottomMargin: Style.space(12)
      clip: true
      boundsBehavior: Flickable.StopAtBounds
      model: cv.rows

      delegate: Item {
        id: line
        required property var modelData
        required property int index
        readonly property bool isSelected: index === cv.selectedIndex
        readonly property color levelTone: cv.levelColor(modelData.level)
        width: table.width
        height: cv.rowHeight

        Rectangle {
          anchors.fill: parent
          radius: Style.space(2)
          color: line.isSelected ? Util.alpha(cv.tone, 0.13)
                 : (line.index % 2 === 1 ? Util.alpha(cv.fg, 0.025) : "transparent")
        }
        Rectangle {
          width: 3
          height: parent.height - Style.space(8)
          anchors.verticalCenter: parent.verticalCenter
          radius: 1
          visible: line.modelData.score > 0
          color: line.levelTone
          opacity: line.modelData.score >= 3 ? 1 : 0.4
        }

        readonly property var cells: [
          String(line.modelData.score),
          line.modelData.proto,
          Model.endpoint(line.modelData.laddr, line.modelData.lport),
          line.modelData.dir === "listen" ? "—" : Model.endpoint(line.modelData.raddr, line.modelData.rport),
          cv.dirGlyphs[line.modelData.dir] + " " + strings.t("dir." + line.modelData.dir),
          line.modelData.proc,
          (line.modelData.whitelisted ? "✓ " : line.modelData.known ? "≈ " : "") + line.modelData.reasons
        ]
        Repeater {
          model: cv.columns.length
          Label {
            required property int index
            x: cv.columnX(index)
            width: cv.columns[index].width > 0 ? cv.columns[index].width - Style.space(8) : line.width - x - Style.space(8)
            anchors.verticalCenter: parent.verticalCenter
            text: line.cells[index]
            color: index === 0 ? (line.modelData.score >= 3 ? line.levelTone : cv.dim)
                   : index === 6 ? cv.dim : cv.fg
            font.bold: index === 0 || (index === 5 && line.modelData.score >= 3)
            font.pixelSize: index === 6 ? Style.font.caption : Style.font.bodySmall
          }
        }

        MouseArea {
          anchors.fill: parent
          cursorShape: Qt.PointingHandCursor
          onClicked: cv.select(line.index)
        }
      }

      Label {
        anchors.centerIn: parent
        visible: table.count === 0
        text: cv.offline ? strings.t("offline.title") + "\n" + strings.t("offline.hint")
              : cv.query !== "" ? strings.t("console.noMatches").arg(cv.query)
              : strings.t("console.empty")
        horizontalAlignment: Text.AlignHCenter
        color: cv.dim
        font.pixelSize: Style.font.body
      }
    }

    // details of the selected socket
    Rectangle {
      id: details
      anchors.left: parent.left
      anchors.right: parent.right
      anchors.bottom: parent.bottom
      height: Style.space(128)
      radius: Style.space(4)
      color: Util.alpha(cv.fg, 0.04)
      border.width: 1
      border.color: cv.selected && cv.selected.score >= 3 ? Util.alpha(cv.levelColor(cv.selected.level), 0.7) : cv.faint
      visible: cv.selected !== null

      Rectangle {
        anchors.top: parent.top
        anchors.left: parent.left
        anchors.leftMargin: Style.space(14)
        width: Style.space(26)
        height: 2
        color: cv.selected ? cv.levelColor(cv.selected.level) : cv.faint
      }

      Label {
        id: bigScore
        x: Style.space(16)
        anchors.verticalCenter: parent.verticalCenter
        width: Style.space(64)
        horizontalAlignment: Text.AlignHCenter
        text: cv.selected ? String(cv.selected.score) : ""
        color: cv.selected ? (cv.selected.score >= 3 ? cv.levelColor(cv.selected.level) : cv.dim) : cv.dim
        font.pixelSize: Style.font.displayLarge * 1.4
        font.bold: true
      }
      Label {
        anchors.top: bigScore.bottom
        anchors.horizontalCenter: bigScore.horizontalCenter
        text: cv.selected ? strings.t("level." + cv.selected.level).toUpperCase() : ""
        color: bigScore.color
        font.pixelSize: Style.font.caption
        font.letterSpacing: 1.4
      }

      Column {
        anchors.left: bigScore.right
        anchors.leftMargin: Style.space(16)
        anchors.right: parent.right
        anchors.rightMargin: Style.space(16)
        anchors.verticalCenter: parent.verticalCenter
        spacing: Style.space(4)

        Row {
          spacing: Style.space(10)
          Label {
            text: cv.selected ? cv.selected.proc : ""
            font.pixelSize: Style.font.title
            font.bold: true
          }
          Label {
            anchors.verticalCenter: parent.verticalCenter
            text: cv.selected
              ? cv.selected.proto + "  " + Model.endpoint(cv.selected.laddr, cv.selected.lport)
                + (cv.selected.dir === "listen" ? "  " + cv.dirGlyphs.listen
                   : "  " + (cv.selected.dir === "in" ? "⟵" : "⟶") + "  " + Model.endpoint(cv.selected.raddr, cv.selected.rport))
              : ""
            color: cv.dim
          }
          Repeater {
            model: cv.selected ? [cv.selected.whitelisted ? "trusted" : "", cv.selected.known ? "known" : ""].filter(function(t) { return t !== "" }) : []
            Rectangle {
              required property string modelData
              anchors.verticalCenter: parent.verticalCenter
              width: tagText.implicitWidth + Style.space(14)
              height: tagText.implicitHeight + Style.space(4)
              radius: height / 2
              color: Util.alpha(Commons.Color.accent, 0.14)
              Label {
                id: tagText
                anchors.centerIn: parent
                text: strings.t("detail." + parent.modelData)
                color: Commons.Color.accent
                font.pixelSize: Style.font.caption
              }
            }
          }
        }

        Repeater {
          model: Model.reasonList(cv.selected).slice(0, 3)
          Label {
            required property string modelData
            width: parent.width
            text: "› " + modelData
            color: cv.fg
          }
        }
        Label {
          visible: cv.selected !== null && Model.reasonList(cv.selected).length === 0
          text: strings.t("detail.noReasons")
          color: Commons.Color.accent
        }
        Label {
          visible: cv.selected !== null && cv.selected.sig !== ""
          width: parent.width
          text: cv.selected ? strings.t("detail.pattern").arg(cv.selected.sig) : ""
          color: cv.dim
          font.pixelSize: Style.font.caption
        }
      }
    }
  }

  // key hints
  Label {
    id: hints
    anchors.bottom: parent.bottom
    anchors.left: parent.left
    anchors.right: parent.right
    horizontalAlignment: Text.AlignHCenter
    text: strings.t("console.hints")
    color: cv.dim
    font.pixelSize: Style.font.caption
    font.letterSpacing: 0.6
  }
}
