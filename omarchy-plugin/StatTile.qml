import QtQuick
import qs.Commons
import qs.Commons as Commons

// A stat tile: big number, small-caps caption, a short accent line on top.
Rectangle {
  id: tile
  property string caption: ""
  property int value: 0
  property color accentColor: Commons.Color.accent
  height: Style.space(52)
  radius: Style.space(3)
  color: Util.alpha(Commons.Color.popups.text, 0.04)
  border.width: 1
  border.color: Util.alpha(Commons.Color.popups.text, 0.12)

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
