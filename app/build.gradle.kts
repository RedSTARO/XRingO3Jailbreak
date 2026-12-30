import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "com.xring.o3.jailbreak"
    compileSdk = 37
    // compose 1.13.x / miuix 0.9.5 需要 37.1+；与 KernelSU 管理器一致取 37.2。
    compileSdkMinor = 2

    defaultConfig {
        applicationId = "com.xring.o3.jailbreak"
        minSdk = 33
        targetSdk = 37
        versionCode = 1
        versionName = "0.1.0"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
    }

    packaging {
        jniLibs {
            // exploit 可执行文件以 .so 形式随 APK 分发：安装时系统解压到 nativeLibraryDir，
            // 那里是可执行目录，绕开 /data/local/tmp 的 noexec 限制；App 域直接 ProcessBuilder 启动。
            useLegacyPackaging = true
        }
        resources {
            excludes += setOf("META-INF/*.version", "META-INF/*.kotlin_module")
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material.icons.extended)

    // KernelSU 管理器同款 UI 库（compose-miuix-ui/miuix）
    implementation(libs.miuix.ui)
    implementation(libs.miuix.preference)
    implementation(libs.miuix.icons.symbol)
    // 底栏 GlassNavigationBar（KernelSU 管理器 miuix 底栏同款）
    implementation(libs.miuix.glass)

    // Shizuku：98260 / 99491 / 64560 需 shell 域执行（tracefs kprobe 与 /proc/slabinfo
    // 在 App 域 untrusted_app 被 SELinux 拒绝），借 Shizuku 的 shell（uid 2000）跑。
    implementation(libs.shizuku.api)
    implementation(libs.shizuku.provider)

    debugImplementation(libs.androidx.compose.ui.tooling)
}
