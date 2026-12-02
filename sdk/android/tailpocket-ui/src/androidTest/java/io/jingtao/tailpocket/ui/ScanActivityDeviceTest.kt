package io.jingtao.tailpocket.ui

import android.content.Intent
import androidx.core.view.WindowCompat
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The scanner Activity's status bar icons follow the system theme (nightly, on an emulator): its window theme
 * is always dark, so without edge-to-edge the icons stay white on the light page. Robolectric does not
 * report the icon appearance a device uses, so this runs on one.
 */
@RunWith(AndroidJUnit4::class)
class ScanActivityDeviceTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()

    @Test fun statusBarIconsAreDarkOnTheLightPage() = statusBarIcons(night = false)

    @Test fun statusBarIconsAreLightOnTheDarkPage() = statusBarIcons(night = true)

    private fun shell(command: String): String =
        instrumentation.uiAutomation.executeShellCommand(command).use { fd ->
            android.os.ParcelFileDescriptor.AutoCloseInputStream(fd).bufferedReader().readText()
        }

    private fun statusBarIcons(night: Boolean) {
        val before = shell("cmd uimode night").substringAfter(": ").trim() // yes, no or auto
        shell("cmd uimode night ${if (night) "yes" else "no"}")
        try {
            val intent = Intent(instrumentation.targetContext, TailPocketQrScanActivity::class.java)
            ActivityScenario.launch<TailPocketQrScanActivity>(intent).use { scenario ->
                scenario.onActivity { activity ->
                    val bars = WindowCompat.getInsetsController(activity.window, activity.window.decorView)
                    assertEquals("dark status bar icons", !night, bars.isAppearanceLightStatusBars)
                }
            }
        } finally {
            shell("cmd uimode night $before")
        }
    }
}
