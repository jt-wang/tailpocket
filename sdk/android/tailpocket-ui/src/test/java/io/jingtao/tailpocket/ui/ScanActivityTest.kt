package io.jingtao.tailpocket.ui

import android.Manifest
import android.app.Application
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import io.jingtao.tailpocket.TailPocketException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.GlobalScope
import kotlinx.coroutines.async
import kotlinx.coroutines.Dispatchers
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow

// TailPocketQrScanActivity, the scanner apps get through the bridge (tailPocket.scan from NSH and React Native)
// and from scan(): with the camera denied, the page offers Pair nearby when asked for and ends the scan with
// "pair-nearby", and its text is readable in light and dark mode.
@Config(sdk = [35], qualifiers = "w360dp-h640dp-xhdpi")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@RunWith(RobolectricTestRunner::class)
class ScanActivityTest {
    @get:Rule val compose = createEmptyComposeRule()

    private val app = ApplicationProvider.getApplicationContext<Application>()
    private val deniedText get() = app.getString(R.string.tailpocket_camera_permission_required)
    private val nearbyText get() = app.getString(R.string.tailpocket_camera_pair_nearby)

    @Before fun denyCamera() {
        shadowOf(app).denyPermissions(Manifest.permission.CAMERA)
        app.getSharedPreferences("io.jingtao.tailpocket.ui", Context.MODE_PRIVATE).edit().clear().commit()
    }

    /** Starts scan() as an app would and opens the Activity it asked for. */
    @OptIn(kotlinx.coroutines.DelicateCoroutinesApi::class)
    private fun startScan(pairNearby: Boolean): Pair<Deferred<String>, ActivityScenario<TailPocketQrScanActivity>> {
        val result = GlobalScope.async(Dispatchers.Unconfined, CoroutineStart.UNDISPATCHED) {
            TailPocketQrScanActivity.scan(app, listOf("tailpocket2:"), pairNearby)
        }
        val intent: Intent = shadowOf(app).nextStartedActivity
        return result to ActivityScenario.launch(intent)
    }

    @Test fun pairNearbyEndsTheScanWithPairNearby() {
        val (result, scenario) = startScan(pairNearby = true)
        scenario.use {
            compose.onNodeWithText(deniedText).assertExists()
            compose.onNodeWithText(nearbyText).performClick()
            compose.waitForIdle()
            assertTrue("the scan is still waiting", result.isCompleted)
            val error = result.getCompletionExceptionOrNull()
            assertTrue("ended with $error", error is TailPocketException)
            assertEquals(TailPocketQrScanActivity.PAIR_NEARBY, (error as TailPocketException).code)
        }
    }

    @Test fun pairNearbyIsOnlyOfferedWhenAskedFor() {
        val (result, scenario) = startScan(pairNearby = false)
        scenario.use {
            compose.onNodeWithText(deniedText).assertExists()
            compose.onNodeWithText(nearbyText).assertDoesNotExist()
        }
        result.cancel()
    }

    @Test fun deniedTextIsReadableInLightMode() = assertReadable()

    @Test fun deniedTextIsReadableInDarkMode() {
        RuntimeEnvironment.setQualifiers("+night")
        assertReadable()
    }

    /** The darkest and lightest pixels in the text's box (text and what is drawn under it) differ by at least WCAG's 4.5:1. */
    private fun assertReadable() {
        val (result, scenario) = startScan(pairNearby = true)
        scenario.use {
            compose.waitForIdle()
            val box = compose.onNodeWithText(deniedText).fetchSemanticsNode().boundsInWindow
            lateinit var image: Bitmap
            scenario.onActivity { activity ->
                val root = activity.window.decorView
                image = Bitmap.createBitmap(root.width, root.height, Bitmap.Config.ARGB_8888)
                root.draw(Canvas(image))
            }
            var low = 1.0
            var high = 0.0
            for (y in box.top.toInt() until box.bottom.toInt()) for (x in box.left.toInt() until box.right.toInt()) {
                val l = luminance(image.getPixel(x, y))
                low = min(low, l)
                high = max(high, l)
            }
            val contrast = (high + 0.05) / (low + 0.05)
            assertTrue("text contrast %.2f:1, want at least 4.5:1".format(contrast), contrast >= 4.5)
        }
        result.cancel()
    }

    private fun luminance(argb: Int): Double {
        fun channel(c: Int) = (c / 255.0).let { if (it <= 0.03928) it / 12.92 else ((it + 0.055) / 1.055).pow(2.4) }
        return 0.2126 * channel(Color.red(argb)) + 0.7152 * channel(Color.green(argb)) + 0.0722 * channel(Color.blue(argb))
    }
}

