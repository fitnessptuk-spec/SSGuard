import QtQuick
import qs.Commons
import qs.Commons as Commons

// A panel card: soft fill, hairline border (in the accent colour when it
// matters), an optional icon + small-caps title and a value on the right.
// Content goes in as children and is laid out in a column below the title.
Rectangle {
  id: card

  property string title: ""
  property string icon: ""
  property string trailing: ""
  property color trailingColor: Util.alpha(Commons.Color.popups.text, 0.55)
  property bool highlighted: false
  property color highlight: Commons.Color.accent
  property int padding: Style.space(12)
  default property alias content: body.data
  readonly property alias bodyWidth: body.width

  implicitHeight: (titleRow.visible ? titleRow.height + Style.space(8) : 0) + body.implicitHeight + padding * 2
  radius: Style.space(6)
  color: highlighted ? Util.alpha(highlight, 0.06) : Util.alpha(Commons.Color.popups.text, 0.035)
  border.width: 1
  border.color: highlighted ? Util.alpha(highlight, 0.75) : Util.alpha(Commons.Color.popups.text, 0.1)
  Behavior on border.color { ColorAnimation { duration: Style.duration(180); easing.type: Easing.OutCubic } }

  Item {
    id: titleRow
    visible: card.title !== ""
    x: card.padding
    y: card.padding
    width: card.width - card.padding * 2
    height: titleText.implicitHeight
    Label {
      id: iconText
      visible: card.icon !== ""
      anchors.verticalCenter: parent.verticalCenter
      text: card.icon
      color: card.highlighted ? card.highlight : Commons.Color.accent
      font.pixelSize: Style.font.bodySmall
      elide: Text.ElideNone
    }
    Label {
      id: titleText
      anchors.left: iconText.visible ? iconText.right : parent.left
      anchors.leftMargin: iconText.visible ? Style.space(6) : 0
      anchors.right: trailingText.left
      anchors.rightMargin: Style.space(8)
      text: card.title.toUpperCase()
      color: Util.alpha(Commons.Color.popups.text, 0.6)
      font.pixelSize: Style.font.caption
      font.bold: true
      font.letterSpacing: 1.5
    }
    Label {
      id: trailingText
      anchors.right: parent.right
      anchors.verticalCenter: parent.verticalCenter
      text: card.trailing
      color: card.trailingColor
      font.pixelSize: Style.font.caption
      font.bold: true
      elide: Text.ElideNone
    }
  }

  Column {
    id: body
    x: card.padding
    y: titleRow.visible ? titleRow.y + titleRow.height + Style.space(8) : card.padding
    width: card.width - card.padding * 2
    spacing: Style.space(6)
  }
}
