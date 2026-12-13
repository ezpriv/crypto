plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// libsodium 1.0.22 built for Android, from the react-native-libsodium fork that ../react-native installs.
val libsodium = file("../../react-native/node_modules/react-native-libsodium/libsodium/build")
val abis = mapOf(
    "arm64-v8a" to "libsodium-android-armv8-a+crypto",
    "armeabi-v7a" to "libsodium-android-armv7-a",
    "x86_64" to "libsodium-android-westmere",
    "x86" to "libsodium-android-i686",
)
val copyLibsodium by tasks.registering(Copy::class) {
    abis.forEach { (abi, dir) -> from(libsodium.resolve("$dir/lib/libsodium.so")) { into(abi) } }
    into(layout.buildDirectory.dir("jniLibs"))
    doFirst { check(libsodium.exists()) { "Run npm install in apps/react-native first: it fetches libsodium for Android" } }
}
tasks.named("preBuild") { dependsOn(copyLibsodium) }

android {
    namespace = "xyz.ezpriv.notifications"
    compileSdk = 36
    defaultConfig {
        applicationId = "xyz.ezpriv.notifications"
        minSdk = 24
        targetSdk = 36
        versionCode = 1
        versionName = "1.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }
    sourceSets["main"].apply {
        // The Kotlin port itself, unchanged: this app is its Android runtime.
        java.srcDir("../../../ports/kotlin/src/main/kotlin")
        assets.srcDir("../../../vectors")
        jniLibs.srcDir(layout.buildDirectory.dir("jniLibs"))
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}

dependencies {
    implementation("net.java.dev.jna:jna:5.19.1@aar")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("junit:junit:4.13.2")
}
