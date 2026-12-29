package app.minutelens.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.calculateCentroid
import androidx.compose.foundation.gestures.calculatePan
import androidx.compose.foundation.gestures.calculateZoom
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableDoubleStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.minutelens.data.WireBar
import app.minutelens.domain.NumberFormat
import app.minutelens.domain.TimeFormat
import app.minutelens.ui.theme.LocalMarketColors
import java.time.Instant
import kotlin.math.max
import kotlin.math.min

/**
 * 1-minute candles + volume drawn with Canvas. X is wall-clock time, so missing minutes are empty space (gaps are
 * never bridged; multi-minute gaps get a dashed outline). A partial (still-open) candle is drawn hollow and dashed
 * with a "PARTIAL" tag. One finger: scrub/tap selects a candle (crosshair). Two fingers: pinch zoom and pan.
 */
@Composable
fun PriceChart(
    bars: List<WireBar>,
    selected: Instant?,
    onSelect: (Instant?) -> Unit,
    modifier: Modifier = Modifier,
    newsMinutes: Set<Instant> = emptySet(),
) {
    if (bars.isEmpty()) {
        Text("No bars in this range (missing minutes are never filled).", modifier.testTag("chart_empty"))
        return
    }
    val colors = LocalMarketColors.current
    val axisColor = MaterialTheme.colorScheme.onSurfaceVariant
    val chartBackground = MaterialTheme.colorScheme.background
    val measurer = rememberTextMeasurer()
    val t0 = bars.first().start
    val totalMin = ((bars.last().end.epochSecond - t0.epochSecond) / 60.0).coerceAtLeast(1.0)
    var viewStart by remember(t0) { mutableDoubleStateOf(0.0) }
    var viewSpan by remember(t0) { mutableDoubleStateOf(totalMin) }
    val minSpan = min(10.0, totalMin)

    fun clampView() {
        viewSpan = viewSpan.coerceIn(minSpan, totalMin)
        viewStart = viewStart.coerceIn(0.0, totalMin - viewSpan)
    }
    // When a minute is selected from outside (e.g. "jump to minute" from a story), centre and zoom on it.
    LaunchedEffect(selected, t0) {
        selected?.let {
            val m = (it.epochSecond - t0.epochSecond) / 60.0
            if (m < viewStart || m > viewStart + viewSpan) {
                viewSpan = min(viewSpan, 90.0).coerceAtLeast(minSpan)
                viewStart = m - viewSpan / 2
                clampView()
            }
        }
    }
    val currentBars by rememberUpdatedState(bars)
    val select by rememberUpdatedState(onSelect)

    val sel = selected?.let { s -> bars.firstOrNull { it.start == s } }
    Column(modifier) {
        ChartReadout(sel, selected)
        Canvas(
            Modifier.fillMaxWidth().height(260.dp).testTag("price_chart")
                .semantics {
                    contentDescription = "One-minute price and volume chart, ${bars.size} bars from " +
                        "${TimeFormat.timeMinute(bars.first().start)} to ${TimeFormat.timeMinute(bars.last().end)}. " +
                        "Last close ${NumberFormat.price(bars.last().close)}${if (bars.last().status == "partial") ", last candle partial" else ""}. " +
                        "Use the List view for an accessible table."
                }
                .pointerInput(t0, totalMin) {
                    fun minuteAt(x: Float): Instant? {
                        val m = viewStart + (x / size.width) * viewSpan
                        val start = t0.plusSeconds((m.toLong()) * 60)
                        // nearest existing bar within ±1 minute; gaps select nothing
                        return currentBars.minByOrNull { kotlin.math.abs(it.start.epochSecond - start.epochSecond) }
                            ?.takeIf { kotlin.math.abs(it.start.epochSecond - start.epochSecond) <= 60 }?.start
                    }
                    awaitEachGesture {
                        val down = awaitFirstDown()
                        minuteAt(down.position.x)?.let(select)
                        while (true) {
                            val event = awaitPointerEvent()
                            val pressed = event.changes.filter { it.pressed }
                            if (pressed.isEmpty()) break
                            if (pressed.size >= 2) {
                                val zoom = event.calculateZoom()
                                val pan = event.calculatePan()
                                val cx = event.calculateCentroid().x
                                val anchor = viewStart + (cx / size.width) * viewSpan
                                viewSpan /= zoom.toDouble().coerceIn(0.5, 2.0)
                                clampView()
                                viewStart = anchor - (cx / size.width) * viewSpan - (pan.x / size.width) * viewSpan
                                clampView()
                            } else {
                                minuteAt(pressed[0].position.x)?.let(select)
                            }
                            event.changes.forEach { it.consume() }
                        }
                    }
                },
        ) {
            val w = size.width; val h = size.height
            val priceH = h * 0.72f; val volTop = h * 0.78f; val volH = h - volTop
            val vEnd = viewStart + viewSpan
            val visible = bars.filter {
                val m = (it.start.epochSecond - t0.epochSecond) / 60.0
                m + 1 >= viewStart && m <= vEnd
            }
            if (visible.isEmpty()) return@Canvas
            var lo = visible.minOf { it.low }; var hi = visible.maxOf { it.high }
            if (hi - lo < 1e-9) { hi += 0.5; lo -= 0.5 }
            val pad = (hi - lo) * 0.06; lo -= pad; hi += pad
            val maxVol = max(1L, visible.maxOf { it.volume })
            val pxPerMin = w / viewSpan.toFloat()
            fun xOf(t: Instant) = ((t.epochSecond - t0.epochSecond) / 60.0 - viewStart).toFloat() * pxPerMin
            fun yOf(p: Double) = (priceH * (1 - (p - lo) / (hi - lo))).toFloat()
            val bodyW = max(1f, pxPerMin * 0.7f)

            // Gaps (absent minutes): dashed outline, never bridged.
            val dash = PathEffect.dashPathEffect(floatArrayOf(8f, 8f))
            visible.zipWithNext().forEach { (a, b) ->
                if (b.start.epochSecond - a.end.epochSecond >= 120) {
                    val x1 = xOf(a.end); val x2 = xOf(b.start)
                    drawRect(axisColor.copy(alpha = 0.35f), Offset(x1, 0f), Size(x2 - x1, priceH), style = Stroke(1.5f, pathEffect = dash))
                }
            }
            // News markers (minute of first receipt).
            newsMinutes.forEach { m ->
                val x = xOf(m) + pxPerMin / 2
                if (x in 0f..w) drawLine(colors.mixed.copy(alpha = 0.55f), Offset(x, 0f), Offset(x, priceH), 2f, pathEffect = dash)
            }
            val partialTags = ArrayList<Offset>()
            visible.forEach { b ->
                val x = xOf(b.start) + pxPerMin / 2
                val up = b.close >= b.open
                val partial = b.status == "partial"
                val col = when { partial -> colors.partial; up -> colors.up; else -> colors.down }
                drawLine(col, Offset(x, yOf(b.high)), Offset(x, yOf(b.low)), max(1f, bodyW / 6))
                val top = yOf(max(b.open, b.close)); val bot = yOf(min(b.open, b.close))
                val bh = max(1.5f, bot - top)
                if (partial) {
                    drawRect(col, Offset(x - bodyW / 2, top), Size(bodyW, bh), style = Stroke(2f, pathEffect = PathEffect.dashPathEffect(floatArrayOf(5f, 4f))))
                    partialTags += Offset(x, yOf(b.high))
                } else drawRect(col, Offset(x - bodyW / 2, top), Size(bodyW, bh))
                val vh = volH * (b.volume.toFloat() / maxVol)
                drawRect(if (partial) colors.partial.copy(alpha = 0.5f) else colors.volume, Offset(x - bodyW / 2, h - vh), Size(bodyW, vh))
            }
            // QA-09: "PARTIAL" tags go on top of everything, on a backing pill, fully inside the canvas. The tag sits
            // left of the candle when the candle is near the right edge, so neither covers the other.
            val tagInset = 4.dp.toPx()
            partialTags.forEach { (x, yHigh) ->
                val tl = measurer.measure("PARTIAL", TextStyle(fontSize = 10.sp, color = colors.partial))
                val tw = tl.size.width.toFloat(); val th = tl.size.height.toFloat()
                val padX = 3.dp.toPx()
                val left = partialTagLeft(x, bodyW, tw, w, tagInset + padX)
                val topY = (yHigh - th - 4f).coerceIn(tagInset, max(tagInset, priceH - th))
                drawRoundRect(chartBackground.copy(alpha = 0.85f), Offset(left - padX, topY - 1f), Size(tw + 2 * padX, th + 2f),
                    androidx.compose.ui.geometry.CornerRadius(4.dp.toPx()))
                drawText(tl, topLeft = Offset(left, topY))
            }
            // Axis labels: price range and visible time range.
            val style = TextStyle(fontSize = 11.sp, color = axisColor)
            drawText(measurer.measure(NumberFormat.price(hi - pad), style), topLeft = Offset(4f, 2f))
            drawText(measurer.measure(NumberFormat.price(lo + pad), style), topLeft = Offset(4f, priceH - 16.sp.toPx()))
            val left = visible.first().start; val right = visible.last().end
            drawText(measurer.measure(TimeFormat.timeMinute(left), style), topLeft = Offset(4f, volTop - 14.sp.toPx()))
            val rl = measurer.measure(TimeFormat.timeMinute(right), style)
            drawText(rl, topLeft = Offset(w - rl.size.width - 4f, volTop - 14.sp.toPx()))
            // Crosshair
            sel?.let { b ->
                val x = xOf(b.start) + pxPerMin / 2
                drawLine(axisColor, Offset(x, 0f), Offset(x, h), 1.5f)
                drawLine(axisColor, Offset(0f, yOf(b.close)), Offset(w, yOf(b.close)), 1f, pathEffect = dash)
            }
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = { val c = viewStart + viewSpan / 2; viewSpan /= 1.6; viewStart = c - viewSpan / 2; clampView() },
                modifier = Modifier.heightIn(min = 48.dp).semantics { contentDescription = "Zoom in" }) { Text("Zoom +") }
            OutlinedButton(onClick = { val c = viewStart + viewSpan / 2; viewSpan *= 1.6; viewStart = c - viewSpan / 2; clampView() },
                modifier = Modifier.heightIn(min = 48.dp).semantics { contentDescription = "Zoom out" }) { Text("Zoom −") }
            OutlinedButton(onClick = { viewStart = 0.0; viewSpan = totalMin; onSelect(null) },
                modifier = Modifier.heightIn(min = 48.dp)) { Text("Reset") }
        }
    }
}

@Composable
private fun ChartReadout(b: WireBar?, selected: Instant?) {
    val text = when {
        b != null -> buildString {
            append(TimeFormat.barRange(b.start, b.end)).append("  ")
            append("O ${NumberFormat.price(b.open)}  H ${NumberFormat.price(b.high)}  L ${NumberFormat.price(b.low)}  C ${NumberFormat.price(b.close)}")
            append("  Vol ${NumberFormat.volume(b.volume)}")
            when (b.status) {
                "partial" -> append("  · PARTIAL — minute still open, not final")
                "corrected" -> append("  · corrected (revision ${b.revision})")
            }
        }
        selected != null -> "${TimeFormat.timeMinute(selected)}: no bar (gap — no trades reported, never filled)"
        else -> "Tap or drag on the chart to read a minute. Pinch to zoom."
    }
    Text(text, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.testTag("chart_readout"))
}

/**
 * Left edge of a "PARTIAL" tag of width [tagW] for a candle centred at [x] on a canvas [width] wide (QA-09): centred
 * on the candle when it fits, otherwise to the left of the candle; always at least [margin] from both edges.
 */
fun partialTagLeft(x: Float, bodyW: Float, tagW: Float, width: Float, margin: Float): Float {
    val centred = x - tagW / 2
    val wanted = if (centred + tagW > width - margin) x - bodyW - tagW else centred
    return wanted.coerceIn(margin, max(margin, width - margin - tagW))
}
