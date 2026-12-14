plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.droidlens.app"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.droidlens.app"
        minSdk = 26
        targetSdk = 34
        versionCode = 7
        versionName = "1.4.2"
        ndk { abiFilters += listOf("arm64-v8a") }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    packaging {
        jniLibs {
            useLegacyPackaging = false
            // Cargo already strips this prebuilt library; packaging needs no local NDK.
            keepDebugSymbols += "**/libdroidlens_core.so"
        }
    }

    testOptions {
        unitTests.all {
            it.testLogging.showStandardStreams = true
            if (System.getenv("DROIDLENS_TEST_NATIVE") == "1") {
                it.systemProperty("java.library.path", rootProject.file("../rust-core/target/release").absolutePath)
                it.systemProperty("droidlens.requireNative", "true")
            }
        }
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.recyclerview:recyclerview:1.3.2")
    testImplementation("junit:junit:4.13.2")
}
