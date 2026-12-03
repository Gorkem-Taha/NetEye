import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.owog.neteye.plugin"
    compileSdk = 35

    defaultConfig {
        minSdk = 26
        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    lint {
        // QUERY_ALL_PACKAGES is intentionally declared for per-app firewall visibility.
        disable += "QueryAllPackagesPermission"
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    // Strictly Apache-2.0 / MIT / BSD dependencies (zero GPL/AGPL).
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.activity:activity-ktx:1.9.3")

    // Wired automatically when included in Tauri v2's generated Android Gradle project.
    if (findProject(":tauri-android") != null) {
        implementation(project(":tauri-android"))
    }
}
