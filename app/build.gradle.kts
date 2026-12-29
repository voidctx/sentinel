import java.io.File

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

val ndkRoot = providers.gradleProperty("android.ndkPath").orNull
    ?: System.getenv("ANDROID_NDK_HOME")?.takeIf { it.isNotBlank() }
    ?: System.getenv("ANDROID_NDK_ROOT")?.takeIf { it.isNotBlank() }
    ?: error(
        "Android NDK path is not configured. Set ANDROID_NDK_HOME, " +
            "ANDROID_NDK_ROOT, or pass -Pandroid.ndkPath=/path/to/ndk."
    )

val ndkHostTag = when {
    System.getProperty("os.name").startsWith("Windows", ignoreCase = true) -> "windows-x86_64"
    System.getProperty("os.name").startsWith("Mac", ignoreCase = true) -> "darwin-x86_64"
    else -> "linux-x86_64"
}
val ndkToolchainBin = File("$ndkRoot/toolchains/llvm/prebuilt/$ndkHostTag/bin")
val ndkClang = File(ndkToolchainBin, "clang" + if (ndkHostTag.startsWith("windows")) ".exe" else "")
val ndkAarch64Clang = File(
    ndkToolchainBin,
    "aarch64-linux-android34-clang" + if (ndkHostTag.startsWith("windows")) ".cmd" else ""
)
val ebpfSrcDir = layout.projectDirectory.dir("src/main/cpp/ebpf").asFile
val ebpfOutDir = layout.buildDirectory.dir("generated/assets/ebpf").get().asFile
val loaderSrc = layout.projectDirectory.file("src/main/cpp/sentinel_bpf_loader.c").asFile
val loaderOutDir = layout.buildDirectory.dir("generated/jniLibs/arm64-v8a").get().asFile

val compileBpfLoader = tasks.register<Exec>("compileBpfLoader") {
    group = "build"
    description = "Compile privileged standalone eBPF loader executable into jniLibs"
    inputs.file(loaderSrc)
    inputs.dir(ebpfSrcDir)
    outputs.dir(loaderOutDir)
    doFirst {
        check(ndkAarch64Clang.isFile) {
            "NDK ARM64 Clang not found: $ndkAarch64Clang. Verify the configured NDK path."
        }
        loaderOutDir.mkdirs()
    }
    commandLine(
        ndkAarch64Clang.absolutePath,
        "-Wall", "-Wextra", "-Werror", "-O2",
        "-fPIE", "-pie",
        "-I${ebpfSrcDir.absolutePath}",
        loaderSrc.absolutePath,
        "-o", File(loaderOutDir, "libsentinel_bpfloader.so").absolutePath,
        "-llog"
    )
}

val compileEbpfPrograms = tasks.register<Exec>("compileEbpfPrograms") {
    group = "build"
    description = "Compile C eBPF programs to BPF ELF bytecode objects using NDK clang"
    inputs.dir(ebpfSrcDir)
    outputs.dir(ebpfOutDir)
    doFirst {
        check(ndkClang.isFile) {
            "NDK Clang not found: $ndkClang. Verify the configured NDK path."
        }
        ebpfOutDir.mkdirs()
    }
    commandLine(
        "bash", "-c",
        """
        set -euo pipefail
        CLANG="${ndkClang.absolutePath}"
        SRC="${ebpfSrcDir.absolutePath}"
        OUT="${ebpfOutDir.absolutePath}"
        for f in "${'$'}SRC"/*.c; do
            name="${'$'}(basename "${'$'}f" .c)"
            "${'$'}CLANG" -target bpf -O2 -g -Wall -Wextra -Werror \
                -I"${'$'}SRC" \
                -D__TARGET_ARCH_arm64 \
                -c "${'$'}f" -o "${'$'}OUT/${'$'}name.o"
        done
        """.trimIndent()
    )
}

android {
    namespace = "dev.voidctx.sentinel"
    compileSdk = 37
    ndkPath = ndkRoot
    ndkVersion = "30.0.16248370"

    defaultConfig {
        applicationId = "dev.voidctx.sentinel"
        minSdk = 34
        targetSdk = 37
        versionCode = 1
        versionName = "0.1.0"

        ndk {
            abiFilters += listOf("arm64-v8a")
        }

        externalNativeBuild {
            ndkBuild {
                arguments += listOf("APP_PLATFORM=android-34")
            }
        }
    }

    buildTypes {
        debug {
            isMinifyEnabled = false
            isDebuggable = true
            signingConfig = null
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            signingConfig = null
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    externalNativeBuild {
        ndkBuild {
            path = file("src/main/cpp/Android.mk")
        }
    }

    sourceSets {
        getByName("main") {
            assets.directories.add(layout.buildDirectory.dir("generated/assets").get().asFile.absolutePath)
            jniLibs.directories.add(layout.buildDirectory.dir("generated/jniLibs").get().asFile.absolutePath)
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
        resources {
            excludes += setOf(
                "/META-INF/{AL2.0,LGPL2.1}",
                "/META-INF/*.kotlin_module"
            )
        }
    }

}

tasks.named("preBuild").configure {
    dependsOn(compileEbpfPrograms, compileBpfLoader)
}

dependencies {
    implementation("androidx.core:core-ktx:1.20.0")
    implementation("androidx.activity:activity-compose:1.13.1")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.11.1")
    implementation("androidx.lifecycle:lifecycle-viewmodel-ktx:2.11.1")
    implementation("top.yukonga.miuix.kmp:miuix-ui:0.9.4")
    implementation("top.yukonga.miuix.kmp:miuix-icons:0.9.4")

}
