package app.minutelens

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Static checks of the security-relevant config (SR-09, SR-19, SR-21, SR-22). */
class ManifestSecurityTest {
    private val manifest = File("src/main/AndroidManifest.xml").readText()
    private val gradle = File("build.gradle.kts").readText()

    @Test fun onlyInternetPermission() {
        val perms = Regex("uses-permission android:name=\"([^\"]+)\"").findAll(manifest).map { it.groupValues[1] }.toList()
        assertEquals(listOf("android.permission.INTERNET"), perms)
    }

    @Test fun backupFullyDisabled() {
        assertTrue(manifest.contains("android:allowBackup=\"false\""))
        assertTrue(manifest.contains("android:dataExtractionRules=\"@xml/data_extraction_rules\""))
        assertTrue(manifest.contains("android:fullBackupContent=\"@xml/backup_rules\""))
        val rules = File("src/main/res/xml/data_extraction_rules.xml").readText()
        for (section in listOf("cloud-backup", "device-transfer")) {
            val body = rules.substringAfter("<$section>").substringBefore("</$section>")
            for (d in listOf("root", "file", "database", "sharedpref", "external")) assertTrue("$section $d", body.contains("domain=\"$d\""))
        }
    }

    @Test fun noCleartextAndSystemTrustOnly() {
        val nsc = File("src/main/res/xml/network_security_config.xml").readText()
        assertTrue(nsc.contains("cleartextTrafficPermitted=\"false\""))
        assertFalse(nsc.contains("src=\"user\""))
        assertFalse(manifest.contains("usesCleartextTraffic=\"true\""))
    }

    @Test fun onlyLauncherExportedAndNoRiskyComponents() {
        assertEquals(1, Regex("android:exported=\"true\"").findAll(manifest).count())
        listOf("WebView", "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN", "android:scheme").forEach { assertFalse(it, manifest.contains(it)) }
    }

    @Test fun releaseIsMinifiedNotDebuggableAndHasNoCommittedSecrets() {
        assertTrue(gradle.contains("isMinifyEnabled = true"))
        assertTrue(gradle.contains("isShrinkResources = true"))
        assertTrue(gradle.contains("isDebuggable = false"))
        assertFalse(gradle.contains("security-crypto"))
        assertFalse(Regex("storePassword\\s*=\\s*\"").containsMatchIn(gradle))
        assertTrue(File("proguard-rules.pro").readText().contains("-assumenosideeffects class android.util.Log"))
    }

    @Test fun noWebViewOrHtmlRenderingInSources() {
        val banned = listOf("WebView", "fromHtml", "Linkify", "autoLink", "LinkAnnotation", "ClickableText", "Intent.parseUri", "EncryptedSharedPreferences")
        File("src/main/java").walkTopDown().filter { it.isFile && it.extension == "kt" }.forEach { f ->
            val t = f.readText().lines().filterNot { it.trimStart().startsWith("//") || it.trimStart().startsWith("*") }.joinToString("\n")
            banned.forEach { b -> assertFalse("$b in ${f.name}", t.contains(b)) }
        }
    }
}
