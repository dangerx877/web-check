package app.minutelens

import android.app.Application

class MinuteLensApp : Application() {
    val container: AppContainer by lazy { containerFactory?.invoke(this) ?: AppContainer(this) }

    companion object {
        /** Tests may replace the wiring (e.g. an in-memory token store under Robolectric). */
        @Volatile var containerFactory: ((Application) -> AppContainer)? = null
    }
}
