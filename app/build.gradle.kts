import java.net.URI
import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

fun isValidReleaseHttpsUrl(raw: String): Boolean {
    val trimmed = raw.trim()
    if (trimmed.isEmpty()) return false
    val uri = try {
        URI(trimmed)
    } catch (_: Exception) {
        return false
    }
    if (!uri.scheme.equals("https", ignoreCase = true)) return false
    if (!uri.rawUserInfo.isNullOrEmpty()) return false
    val host = (uri.host ?: "").lowercase().trim('[', ']')
    if (host.isEmpty()) return false
    if (host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "10.0.2.2") return false
    if (host.startsWith("192.168.") || host.startsWith("10.") || host.startsWith("169.254.")) return false
    val parts = host.split(".")
    if (parts.size == 4) {
        val first = parts[0].toIntOrNull()
        val second = parts[1].toIntOrNull()
        if (first == 172 && second != null && second in 16..31) return false
    }
    return true
}

fun escapeBuildConfigString(value: String): String {
    return value.replace("\\", "\\\\").replace("\"", "\\\"")
}

val releaseUrlCandidate = (
    project.findProperty("LINKVYUH_RELEASE_BACKEND_URL") as? String
        ?: System.getenv("LINKVYUH_RELEASE_BACKEND_URL")
        ?: ""
).trim()
val releaseBackendUrl = if (isValidReleaseHttpsUrl(releaseUrlCandidate)) releaseUrlCandidate else ""

val keystorePropertiesFile = rootProject.file("keystore.properties")
val keystoreProperties = Properties().apply {
    if (keystorePropertiesFile.isFile) {
        keystorePropertiesFile.inputStream().use { load(it) }
    }
}

fun readSigningConfigValue(key: String): String {
    return (
        project.findProperty(key) as? String
            ?: System.getenv(key)
            ?: keystoreProperties.getProperty(key)
            ?: ""
    ).trim()
}

val releaseKeystorePath = readSigningConfigValue("LINKVYUH_KEYSTORE_PATH")
val releaseKeystorePassword = readSigningConfigValue("LINKVYUH_KEYSTORE_PASSWORD")
val releaseKeyAlias = readSigningConfigValue("LINKVYUH_KEY_ALIAS")
val releaseKeyPassword = readSigningConfigValue("LINKVYUH_KEY_PASSWORD")

val releaseSigningValues = listOf(
    releaseKeystorePath,
    releaseKeystorePassword,
    releaseKeyAlias,
    releaseKeyPassword
)
val anyReleaseSigningProvided = releaseSigningValues.any { it.isNotEmpty() }
val allReleaseSigningProvided = releaseSigningValues.all { it.isNotEmpty() }

if (anyReleaseSigningProvided) {
    if (!allReleaseSigningProvided || !file(releaseKeystorePath).isFile) {
        throw GradleException(
            "Incomplete or invalid release signing configuration. " +
                "Provide all required signing properties and a valid keystore file."
        )
    }
}

val hasReleaseSigning = allReleaseSigningProvided

android {
    namespace = "com.linkvyuh.app"
    compileSdk {
        version = release(37)
    }

    defaultConfig {
        applicationId = "com.linkvyuh.app"
        minSdk = 26
        targetSdk = 37
        versionCode = 1
        versionName = "1.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(releaseKeystorePath)
                storePassword = releaseKeystorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }

    buildTypes {
        debug {
            // Development build retains local HTTP backend access for emulator and LAN testing.
            buildConfigField("String", "DEFAULT_BACKEND_URL", "\"http://192.168.10.4:8000\"")
            buildConfigField("boolean", "ALLOW_BACKEND_OVERRIDE", "true")
        }
        release {
            // Release build never embeds LAN/emulator/HTTP URLs; blank fails closed when unset.
            buildConfigField("String", "DEFAULT_BACKEND_URL", "\"${escapeBuildConfigString(releaseBackendUrl)}\"")
            buildConfigField("boolean", "ALLOW_BACKEND_OVERRIDE", "false")
            if (hasReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "src/main/keepRules/rules.keep"
            )
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
}

dependencies {
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)

    // Networking: Retrofit & OkHttp
    implementation(libs.retrofit)
    implementation(libs.retrofit.converter.gson)
    implementation(libs.okhttp)
    implementation(libs.okhttp.logging)
    implementation(libs.gson)
    testImplementation(libs.junit)
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
    androidTestImplementation(libs.androidx.espresso.core)
    androidTestImplementation(libs.androidx.junit)
    debugImplementation(libs.androidx.compose.ui.test.manifest)
    debugImplementation(libs.androidx.compose.ui.tooling)
}