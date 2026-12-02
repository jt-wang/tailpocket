package io.jingtao.tailpocket.ui

import android.content.Context
import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.ui.Modifier
import io.jingtao.tailpocket.TailPocket
import io.jingtao.tailpocket.TailPocketException
import kotlinx.coroutines.CompletableDeferred
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * A full-screen [TailPocketQrScanner]; [scan] opens it from anywhere and returns the invite text. It draws in
 * its own light or dark Material theme (following the system), since it has no app theme around it.
 */
class TailPocketQrScanActivity : ComponentActivity() {
    private var request = -1L

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // The manifest's window theme is always dark; this makes the status and navigation bar icons follow the system theme too.
        enableEdgeToEdge()
        request = intent.getLongExtra(EXTRA_REQUEST, -1)
        val prefixes = intent.getStringArrayExtra(EXTRA_PREFIXES)?.toList() ?: listOf(TailPocket.DEFAULT_PREFIX)
        val pairNearby = intent.getBooleanExtra(EXTRA_PAIR_NEARBY, false)
        setContent {
            MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) {
                Surface(Modifier.fillMaxSize()) {
                    TailPocketQrScanner(
                        modifier = Modifier.safeDrawingPadding(),
                        prefixes = prefixes,
                        onInvite = { text ->
                            waiting.remove(request)?.complete(text)
                            finish()
                        },
                        onPairNearby = if (pairNearby) ({
                            waiting.remove(request)?.completeExceptionally(TailPocketException(PAIR_NEARBY))
                            finish()
                        }) else null,
                    )
                }
            }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        if (isFinishing) waiting.remove(request)?.completeExceptionally(TailPocketException("cancelled"))
    }

    companion object {
        private const val EXTRA_REQUEST = "tailPocket.request"
        private const val EXTRA_PREFIXES = "tailPocket.prefixes"
        private const val EXTRA_PAIR_NEARBY = "tailPocket.pairNearby"

        /** The error code [scan] throws when the user chose "Pair nearby" on the camera-denied page. */
        const val PAIR_NEARBY = "pair-nearby"
        private val waiting = ConcurrentHashMap<Long, CompletableDeferred<String>>()
        private val ids = AtomicLong()

        /** Shows the scanner and suspends until a code is scanned (or throws "cancelled"). */
        suspend fun scan(context: Context, prefix: String = TailPocket.DEFAULT_PREFIX): String = scan(context, listOf(prefix))

        /** As [scan], for the first invite with any of [prefixes]. */
        suspend fun scan(context: Context, prefixes: List<String>): String = scan(context, prefixes, pairNearby = false)

        /**
         * As [scan]; with [pairNearby], the camera-denied page also offers "Pair nearby", and choosing it ends the
         * scan with a [TailPocketException] whose code is [PAIR_NEARBY], so the app can turn to nearby pairing.
         */
        suspend fun scan(context: Context, prefixes: List<String>, pairNearby: Boolean): String {
            val id = ids.incrementAndGet()
            val result = CompletableDeferred<String>()
            waiting[id] = result
            context.startActivity(Intent(context, TailPocketQrScanActivity::class.java).putExtra(EXTRA_REQUEST, id).putExtra(EXTRA_PREFIXES, prefixes.toTypedArray())
                .putExtra(EXTRA_PAIR_NEARBY, pairNearby)
                .apply { if (context !is android.app.Activity) addFlags(Intent.FLAG_ACTIVITY_NEW_TASK) })
            return try { result.await() } finally { waiting.remove(id) }
        }
    }
}
