plugins {
    kotlin("jvm") version "2.5.0"
}

repositories {
    mavenCentral()
}

dependencies {
    // On Android, use "net.java.dev.jna:jna:5.19.1@aar" and ship libsodium 1.0.22's libsodium.so per ABI.
    implementation("net.java.dev.jna:jna:5.19.1")
    testImplementation(kotlin("test"))
    testImplementation("org.json:json:20260814")
}

kotlin {
    jvmToolchain(17)
}

tasks.test {
    useJUnitPlatform()
    // Where libsodium 1.0.22 lives on the test machine: Homebrew's by default.
    systemProperty("jna.library.path", System.getenv("SODIUM_LIB_DIR") ?: "/opt/homebrew/lib")
    environment("EZPRIV_ROOT", rootDir.resolve("../..").canonicalPath)
    System.getenv("EZPRIV_WRITE_CROSS")?.let { environment("EZPRIV_WRITE_CROSS", it) }
    testLogging { events("passed", "skipped", "failed"); exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL }
}
