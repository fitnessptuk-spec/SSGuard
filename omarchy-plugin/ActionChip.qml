import QtQuick
import qs.Commons
import qs.Commons as Commons

// A small clickable action: icon + label, hairline border, hover tint.
Rectangle {
  id: action
  property string icon: ""
  property string text: ""
  property color tint: Commons.Color.accent
  signal activated()

  implicitWidth: row.implicitWidth + Style.space(14)
  implicitHeight: row.implicitHeight + Style.space(6)
  width: implicitWidth
  height: implicitHeight
  radius: Style.space(4)
  color: mouse.containsMouse ? Util.alpha(tint, 0.16) : "transparent"
  border.width: 1
  border.color: mouse.containsMouse ? Util.alpha(tint, 0.8) : Util.alpha(Commons.Color.popups.text, 0.16)
  Behavior on color { ColorAnimation { duration: Style.duration(120) } }

  Row {
    id: row
    anchors.centerIn: parent
    spacing: Style.space(5)
    Label { text: action.icon; color: action.tint; font.pixelSize: Style.font.caption; elide: Text.ElideNone }
    Label { text: action.text; font.pixelSize: Style.font.caption; elide: Text.ElideNone }
  }
  MouseArea {
    id: mouse
    anchors.fill: parent
    hoverEnabled: true
    cursorShape: Qt.PointingHandCursor
    onClicked: action.activated()
  }
}
