// The Kotlin binding (../src, with the UniFFI code bindings/generate.sh
// writes there) and AndroidKeystore, as an Android library. The native
// library goes in src/main/jniLibs/<abi>/libkontor_ffi.so, built with
// `cargo ndk -t <abi> -o bindings/kotlin/android/src/main/jniLibs build
// --release -p kontor-ffi`.
plugins {
    id("com.android.library") version "8.7.3"
    id("org.jetbrains.kotlin.android") version "2.2.0"
}

android {
    namespace = "kontor"
    compileSdk = 35

    defaultConfig {
        // The Android Keystore's AES-GCM keys.
        minSdk = 26
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    sourceSets {
        getByName("main") {
            kotlin.srcDir("../src")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin {
    jvmToolchain(17)
}

dependencies {
    implementation("net.java.dev.jna:jna:5.17.0@aar")
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("junit:junit:4.13.2")
}
