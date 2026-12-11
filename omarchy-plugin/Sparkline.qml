import QtQuick
import qs.Commons
import qs.Commons as Commons

// A small multi-series line chart with a soft fill under the first series:
// the last few minutes of sockets and threats.
//   series: [{ values: [..], color: "#..", fill: true }]
Item {
  id: spark

  property var series: []
  property real minimumMax: 4        // keeps a flat, quiet line near the bottom
  property color gridColor: Util.alpha(Commons.Color.popups.text, 0.08)

  implicitHeight: Style.space(64)

  onSeriesChanged: canvas.requestPaint()
  onWidthChanged: canvas.requestPaint()
  onHeightChanged: canvas.requestPaint()

  Canvas {
    id: canvas
    anchors.fill: parent
    renderStrategy: Canvas.Cooperative
    onPaint: {
      let ctx = getContext("2d")
      ctx.reset()
      let w = width, h = height
      let pad = 2
      ctx.strokeStyle = spark.gridColor
      ctx.lineWidth = 1
      for (let g = 1; g <= 3; g++) {
        let gy = Math.round(pad + (h - 2 * pad) * g / 4) + 0.5
        ctx.beginPath(); ctx.moveTo(0, gy); ctx.lineTo(w, gy); ctx.stroke()
      }
      let list = Array.isArray(spark.series) ? spark.series : []
      let top = spark.minimumMax
      list.forEach(function(s) { (s.values || []).forEach(function(v) { if (v > top) top = v }) })
      top *= 1.15
      list.forEach(function(s) {
        let vals = s.values || []
        let n = vals.length
        if (n < 2) return
        let xs = [], ys = []
        for (let i = 0; i < n; i++) {
          xs.push(pad + (w - 2 * pad) * i / (n - 1))
          ys.push(h - pad - (h - 2 * pad) * Math.max(0, vals[i]) / top)
        }
        if (s.fill) {
          let grad = ctx.createLinearGradient(0, 0, 0, h)
          grad.addColorStop(0, Qt.rgba(s.color.r, s.color.g, s.color.b, 0.28))
          grad.addColorStop(1, Qt.rgba(s.color.r, s.color.g, s.color.b, 0.0))
          ctx.fillStyle = grad
          ctx.beginPath()
          ctx.moveTo(xs[0], h)
          for (let f = 0; f < n; f++) ctx.lineTo(xs[f], ys[f])
          ctx.lineTo(xs[n - 1], h)
          ctx.closePath()
          ctx.fill()
        }
        ctx.strokeStyle = s.color
        ctx.lineWidth = s.width || 1.6
        ctx.lineJoin = "round"
        ctx.lineCap = "round"
        ctx.beginPath()
        ctx.moveTo(xs[0], ys[0])
        for (let k = 1; k < n; k++) ctx.lineTo(xs[k], ys[k])
        ctx.stroke()
        // the latest value as a dot
        ctx.fillStyle = s.color
        ctx.beginPath()
        ctx.arc(xs[n - 1], ys[n - 1], 2.5, 0, Math.PI * 2)
        ctx.fill()
      })
    }
  }
}
