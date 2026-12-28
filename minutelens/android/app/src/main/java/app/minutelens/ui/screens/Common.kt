package app.minutelens.ui.screens

import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Base for screens with live data. [onForeground] runs only while the screen is STARTED (visible); it is cancelled
 * when the app goes to the background, so the phone never polls or streams in the background.
 */
abstract class ForegroundViewModel : ViewModel() {
    private var job: Job? = null

    fun start() {
        if (job?.isActive == true) return
        job = viewModelScope.launch { onForeground() }
    }

    fun stop() {
        job?.cancel()
        job = null
    }

    protected abstract suspend fun onForeground()

    /** Fallback refresh at least once per minute while open (in addition to the SSE stream). */
    protected suspend fun everyMinute(block: suspend () -> Unit) {
        while (kotlinx.coroutines.currentCoroutineContext().isActive) {
            delay(60_000)
            block()
        }
    }

    override fun onCleared() { stop() }
}

/** Starts/stops a [ForegroundViewModel] with the lifecycle of the hosting screen. */
@Composable
fun ForegroundEffect(vm: ForegroundViewModel) {
    val owner = LocalLifecycleOwner.current
    DisposableEffect(owner, vm) {
        val obs = LifecycleEventObserver { _, e ->
            when (e) {
                Lifecycle.Event.ON_START -> vm.start()
                Lifecycle.Event.ON_STOP -> vm.stop()
                else -> Unit
            }
        }
        owner.lifecycle.addObserver(obs)
        if (owner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) vm.start()
        onDispose { owner.lifecycle.removeObserver(obs); vm.stop() }
    }
}
