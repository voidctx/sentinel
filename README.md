# Sentinel

> **Status:** Early development (`v0.1.0`) - experimental. Things may change, break, or require manual setup.

Sentinel is an offline-first Android security and policy-enforcement app (`dev.voidctx.sentinel`) built for power users who want direct, transparent control over what apps can access and execute on their device - without routing traffic through a local VPN, without telemetry.

It is a small personal experiment and is shared in the open with the hope that others who care about device control can use it, learn from it, break it, and help shape where it goes next.

---

## Philosophy

- **Layered enforcement:** Prefer kernel-level controls (eBPF / optional `.ko` module) when available, with a clean root-based fallback when they are not.
- **Explicit modes, no magic:** You choose how Sentinel enforces policy.
- **Inspectable & hackable:** Small codebase, standard Android/NDK/Linux tooling, open source.

---

## Features & Modules

Sentinel organizes enforcement into modular backends and two global operating modes:

### Operating Modes
- **Kernel Mode** - Uses eBPF programs/maps (`sentinel_ebpf_fw`, `sentinel_ebpf_exec`), an optional loadable GKI kernel module (`sentinel_kmi.ko`), or both as available.
- **Root Mode** - Uses root-based netfilter, shell, and Android framework mechanisms without eBPF or `.ko` modules.

### Modules
- **Firewall (`FirewallModule`)** - Per-UID network policy enforcement via eBPF/kmi or root netfilter backends.
- **Execution Control (`ExecutionControlModule`)** - Execution policy hooks (`lsm/bprm_check_security` in eBPF) and process controls.
- **Hardware Control (`HardwareControlModule`)** - Sensor and radio controls via root and framework backends.
- **Permission Control (`PermissionControlModule`)** - Android permission inspection and management.
- **Integrity (`IntegrityModule`) & System Inspectors** - Environment checks and capability detection.

---

## Requirements

- **Device:** Android 14+, `arm64-v8a`
- **Privileges:** Root access (and a kernel supporting eBPF / LSM BPF or a matching GKI module if you want **Kernel Mode**)
- **Build environment:**
  - JDK 21+
  - Android SDK (`compileSdk = 37`, `targetSdk = 37`)
  - Android NDK (`r30`, or set `ANDROID_NDK_ROOT`)
  - Matching GKI kernel headers + LLVM toolchain *(only if building `sentinel_kmi.ko`)*

---

## Building from Source

### Android App (includes eBPF programs & BPF loader)
```bash
export ANDROID_NDK_ROOT=/path/to/your/android-ndk
./gradlew assembleDebug
```
During `preBuild`, Gradle automatically runs:
- `compileEbpfPrograms` - compiles `app/src/main/cpp/ebpf/*.c` into BPF ELF objects under `assets/ebpf/`.
- `compileBpfLoader` - compiles `sentinel_bpf_loader.c` into `libsentinel_bpfloader.so` under `jniLibs/arm64-v8a/`.
- `ndkBuild` - builds the JNI library (`sentinel_jni.c`).

> Note: Debug and release build types currently have `signingConfig = null`. Sign the APK with your own keystore before installing a release build.

### Optional Kernel Module (`sentinel_kmi.ko`)

> **Not automated yet:** Building `sentinel_kmi.ko` is **not** part of the Gradle build or automated scripts. The Android NDK alone only ships userspace/BPF toolchains and cannot compile a loadable `.ko` that passes `CONFIG_MODVERSIONS` / KMI CRC checks.

If you want to build and use the kernel module, you must do the following manually:

#### 1. Prepare matching kernel build inputs:
   - The **exact matching GKI kernel headers / prepared build tree** for your device's kernel branch (for example, `android12-5.10` common kernel source, or prebuilt GKI `kernel_headers` + `Module.symvers`).
   - The **matching LLVM/Clang toolchain** (`clang`, `llvm-ar`, `ld.lld` matching that GKI branch, e.g. `clang-r416183b` for `android12-5.10`).
#### 2. Compile the module: `make -C app/src/main/cpp/kmod KDIR=/path/to/gki-out ARCH=arm64 LLVM=1`
#### 3. Copy or load the resulting `.ko` manually:
   - Copy the built `sentinel_kmi.ko` to `/data/data/dev.voidctx.sentinel/files/sentinel_kmi.ko`
   - **Or** load it directly as root with `insmod /path/to/sentinel_kmi.ko`.
#### 4. Verify detection: 
   - In **Kernel Mode**, Sentinel automatically checks for `/proc/sentinel_kmi/status` and uses the module alongside eBPF maps when present.

---

## How to Use

1. Install on a rooted device running Android 14+.
2. Launch **Sentinel** and pick your global operating mode (**Kernel Mode** or **Root Mode**) on the first-launch screen.
3. Use **Dashboard** to check detected capabilities and backend status.
4. Configure per-app and global rules under **Apps**, **Network**, and **Execution**.

> **Safety note:** Because Sentinel can restrict network access and process execution, be careful when enabling default-deny policies. Critical system UIDs are protected by `CriticalIdentityRegistry` and kernel-side allowlists, but this is still `v0.1.0` so test on a device you can recover.

---

## Contributing

Contributions, bug reports, device/kernel compatibility notes, and documentation improvements are welcome. Because this project is still young:

1. **Open an issue or start a discussion** before major architectural changes.
2. **Keep pull requests small and focused** so they are easy to review and test.
3. **Never add telemetry.**
4. **Respect the license split** (see below) when adding or modifying files.

---

## Licensing

Sentinel is **GPLv3** overall, with **`GPL-2.0-or-later`** for kernel-space components that must remain compatible with the Linux kernel (`GPL-2.0-only`):

- **Repository root ([LICENSE](LICENSE)):** GNU General Public License v3.0 (covers the Android app, UI, Kotlin code, JNI bridge, and userspace loader).
- **eBPF programs ([app/src/main/cpp/ebpf/LICENSE](app/src/main/cpp/ebpf/LICENSE)):** GNU General Public License v2.0 or later (`GPL-2.0-or-later`).
- **Kernel module ([app/src/main/cpp/kmod/LICENSE](app/src/main/cpp/kmod/LICENSE)):** GNU General Public License v2.0 or later (`GPL-2.0-or-later`).

### Third-Party Dependencies

All third-party libraries remain under their own licenses (Apache-2.0 is compatible with GPLv3):

| Dependency | Version | Scope | License |
| :--- | :--- | :--- | :--- |
| `androidx.core:core-ktx` | `1.20.0` | Runtime | Apache-2.0 |
| `androidx.activity:activity-compose` | `1.13.1` | Runtime | Apache-2.0 |
| `androidx.lifecycle:lifecycle-runtime-compose` | `2.11.1` | Runtime | Apache-2.0 |
| `androidx.lifecycle:lifecycle-viewmodel-ktx` | `2.11.1` | Runtime | Apache-2.0 |
| `top.yukonga.miuix.kmp:miuix-ui` | `0.9.4` | Runtime | Apache-2.0 |
| `top.yukonga.miuix.kmp:miuix-icons` | `0.9.4` | Runtime | Apache-2.0 |
