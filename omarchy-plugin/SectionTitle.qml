import QtQuick
import qs.Commons
import qs.Commons as Commons

// Small-caps section title with a hairline running to the right.
Item {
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
