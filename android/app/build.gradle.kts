plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.embengdns.v3"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.embengdns.v3"
        minSdk = 26
        targetSdk = 34
        // versionCode naik tiap build CI (nomor run): dulu tetap 1
        // selamanya, Android menganggap APK baru bukan update.
        // Lokal (tanpa env CI) jatuh ke 1.
        versionCode = System.getenv("GITHUB_RUN_NUMBER")?.toIntOrNull() ?: 1
        versionName = "0.1." + (System.getenv("GITHUB_RUN_NUMBER") ?: "0")
        ndk {
            // Dua arsitektur: arm64 (HP modern) + armeabi-v7a (HP lama/murah).
            abiFilters += listOf("arm64-v8a", "armeabi-v7a")
        }
    }

    signingConfigs {
        // Keystore debug STABIL di repo: dulu tiap run CI membuat
        // debug key baru di runner segar, tanda tangan APK berubah
        // tiap build, install menimpa APK lama GAGAL konflik tanda
        // tangan diam-diam (layar tidak berubah walau "sudah
        // install" — kejadian 2026-12-15). Repo private; pindah ke
        // secret CI bila nanti perlu kunci rilis sungguhan.
        getByName("debug") {
            storeFile = file("../debug.keystore")
            storePassword = "android"
            keyAlias = "androiddebugkey"
            keyPassword = "android"
            storeType = "PKCS12"
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            signingConfig = signingConfigs.getByName("debug")
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
        debug {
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
            // libembengdns.so adalah executable (punya main), bukan library JNI:
            // harus terekstrak ke nativeLibraryDir supaya bisa dieksekusi.
            useLegacyPackaging = true
        }
    }
}

dependencies {
    // v2: TANPA SSH — inner protocol diganti proxy SOCKS5, dependensi
    // JSch sudah dihapus (dulu: com.github.mwiede:jsch:0.2.21).
    // UI: Material Components resmi Google (Material 3 versi Views).
    // Dipilih Paulina: tampilan Material, paling ringan & stabil, tanpa Compose.
    implementation("com.google.android.material:material:1.12.0")
    // v3 DoQ prototipe (LGPL-3.0) — keputusan lisensi sebelum share luas.
    implementation("tech.kwik:kwik:0.12.5")
}
