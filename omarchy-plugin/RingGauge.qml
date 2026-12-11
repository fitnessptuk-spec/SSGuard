import QtQuick
import qs.Commons
import qs.Commons as Commons

// A radial gauge: a 270° arc on a faint track with a value and a caption in
// the middle (the threat score, 0–10). The arc eases to new values.
Item {
  id: ring

  property real value: 0
  property real maximum: 10
  property color color: Commons.Color.accent
  property color trackColor: Util.alpha(Commons.Color.popups.text, 0.12)
  property real thickness: Math.max(3, width * 0.075)
  property string centerText: ""
  property string caption: ""
  property real centerSize: width * 0.3

  implicitWidth: Style.space(96)
  implicitHeight: implicitWidth

  property real shown: Math.max(0, Math.min(maximum, value))
  Behavior on shown { NumberAnimation { duration: Style.duration(260); easing.type: Easing.OutCubic } }

  onShownChanged: canvas.requestPaint()
  onColorChanged: canvas.requestPaint()
  onTrackColorChanged: canvas.requestPaint()
  onWidthChanged: canvas.requestPaint()

  Canvas {
    id: canvas
    anchors.fill: parent
    renderStrategy: Canvas.Cooperative
    onPaint: {
      let ctx = getContext("2d")
      ctx.reset()
      let r = Math.min(width, height) / 2 - ring.thickness / 2 - 1
      if (r <= 0) return
      let start = Math.PI * 0.75
      let sweep = Math.PI * 1.5
      ctx.lineCap = "round"
      ctx.lineWidth = ring.thickness
      ctx.strokeStyle = ring.trackColor
      ctx.beginPath()
      ctx.arc(width / 2, height / 2, r, start, start + sweep, false)
      ctx.stroke()
      let f = ring.maximum > 0 ? ring.shown / ring.maximum : 0
      if (f > 0.001) {
        ctx.strokeStyle = ring.color
        ctx.beginPath()
        ctx.arc(width / 2, height / 2, r, start, start + sweep * f, false)
        ctx.stroke()
      }
    }
  }

  Column {
    anchors.centerIn: parent
    anchors.verticalCenterOffset: ring.height * 0.04
    Label {
      anchors.horizontalCenter: parent.horizontalCenter
      text: ring.centerText
      color: ring.color
      font.pixelSize: ring.centerSize
      font.bold: true
      elide: Text.ElideNone
    }
    Label {
      anchors.horizontalCenter: parent.horizontalCenter
      visible: ring.caption !== ""
      text: ring.caption
      color: Util.alpha(Commons.Color.popups.text, 0.55)
      font.pixelSize: Math.max(Style.font.caption * 0.85, ring.width * 0.1)
      font.letterSpacing: 1
      elide: Text.ElideNone
    }
  }
}
