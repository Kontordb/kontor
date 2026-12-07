// The Kotlin binding as an Android library, with tests that run on a device
// or an emulator (`gradle connectedCheck`, CI's `android` job).
pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "kontor"
