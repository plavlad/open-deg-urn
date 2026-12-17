package ru.opendeg.qrpass.platform

import android.graphics.ImageFormat
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import java.util.concurrent.atomic.AtomicBoolean

class QrCameraAnalyzer(
    private val isPaused: () -> Boolean,
    private val onQrDetected: (String) -> Unit
) : ImageAnalysis.Analyzer {

    private val reader = MultiFormatReader().apply {
        setHints(
            mapOf(
                DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
                DecodeHintType.TRY_HARDER to true
            )
        )
    }

    private val busy = AtomicBoolean(false)

    override fun analyze(image: ImageProxy) {
        if (isPaused() || !busy.compareAndSet(false, true)) {
            image.close()
            return
        }
        try {
            if (image.format != ImageFormat.YUV_420_888 &&
                image.format != ImageFormat.YUV_422_888 &&
                image.format != ImageFormat.YUV_444_888
            ) {
                return
            }

            val yPlane = image.planes[0]
            val buffer = yPlane.buffer
            val data = ByteArray(buffer.remaining())
            buffer.get(data)

            val width = image.width
            val height = image.height
            val rowStride = yPlane.rowStride

            val yData = if (rowStride == width) {
                data
            } else {
                ByteArray(width * height).also { out ->
                    for (row in 0 until height) {
                        val srcOffset = row * rowStride
                        val length = minOf(width, data.size - srcOffset)
                        if (length > 0) {
                            System.arraycopy(data, srcOffset, out, row * width, length)
                        }
                    }
                }
            }

            val source = PlanarYUVLuminanceSource(
                yData, width, height, 0, 0, width, height, false
            )
            val binaryBitmap = BinaryBitmap(HybridBinarizer(source))
            val result = runCatching { reader.decodeWithState(binaryBitmap) }.getOrNull()
            if (result != null && result.text.isNotBlank()) {
                onQrDetected(result.text)
            }
        } finally {
            reader.reset()
            busy.set(false)
            image.close()
        }
    }
}
