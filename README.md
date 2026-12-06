# SamTimer — SM-A366E fork

One-tap Android root for the **Samsung Galaxy A36 5G (SM-A366E / a36xq)**, built around the
**CVE-2026-98260** timer exploit (posix-cpu-timers UAF) and a **Samsung KernelSU v2.2**
late-load module.

- **Fork:** https://github.com/TheMMMchk/SamTimer
- **Upstream:** https://github.com/yoro1836/SamTimer
- **Based on:** the `CVE-2026-98260-aurora` timer LPE port (that is what `app/src/main/cpp/timer.c` evolved from)

> [!WARNING]
> For devices you own or are explicitly authorized to test. The timer UAF is probabilistic.
> On success the payload exits cleanly; a missed plant parks the process with the stale timer
> node held. Never kill the parked process while the system is running — the reap can oops the
> kernel. A normal reboot usually clears it; if the phone hangs, hard-reset (Volume Down +
> Power, ~10 s). A reset always restores a clean, unrooted state.

## This fork

| | |
| --- | --- |
| Device | **SM-A366E** (Galaxy A36 5G, `a36xq`, Snapdragon 6 Gen 3) |
| Tested firmware | **A366EXXUCDZIF** (One UI 9 / Android 17) |
| Kernel | `6.6.118-android15-8-34442516-user-abA366EXXUCDZIF-4k` |
| Root module | **Samsung KernelSU v2.2** (`ksud samsung-v2.2`, uapi 5) |
| Manager | **Samsung KernelSU v2.2** (`me.weishu.kernelsu`, versionName `samsung-v2.2`) |
| Execution context | Shizuku UserService (uid 2000 / shell) |

The INS and CAC `A366EXXUCDZIF` AP files are byte-identical; the same offsets apply to both.
Bootloader stays locked — nothing is flashed.

## Overview

| | |
| --- | --- |
| Exploit | CVE-2026-98260 (`app/src/main/cpp/timer.c`, built by Gradle) |
| Read/write | pipe_buffer kernel read + pipe merge write |
| Root injection | fake `work_struct` → `system_unbound_wq` → `call_usermodehelper_exec_work` |
| KDP bypass | system shell bind-mounts `mntexec` over `/system/bin/logcat`; the helper is exec'ed by path, not from `/data` |
| DEFEX bypass | `mntexec` creates a private mount namespace and binds ksud over `/system/bin/init`, so the final process runs under the init/root rules |
| Root module | Samsung KernelSU v2.2 (`ksud_sam22`) |
| Root lifetime | Per-boot (late-load lives in RAM; cleared on reboot) |

Verified on **SM-A366E**, kernel `6.6.118-android15-8-34442516-user-abA366EXXUCDZIF-4k`,
clean boot, two successful runs (Samsung KernelSU manager shows Working / Jailbreak mode).

### Fork changes

- A366E/A366EXXUCDZIF offsets and struct layouts (`app/src/main/cpp/offsets_a366e.h`):
  `KERNEL_PHYS_LOAD=0xa8000000`, `WQ_DFL_PWQ_OFF=0xb0`, pipe/workqueue/SELinux addresses.
- Physical load is fixed (no virtual KASLR slide for the banner); `linux_banner` is validated
  before any workqueue pointer is dereferenced.
- KDP/DEFEX-safe late-load: `mntexec` helper + `/system/bin/init` bind; Samsung ksud first,
  KernelSU-Next only as a fallback.
- Samsung v2.2 `ksud late-load --kmi android15-6.6 --package-name me.weishu.kernelsu`.
- `PLANT_PARK_ON_MISS`: a missed plant parks instead of repair/retry (the retry path used to
  oops in `rb_next`). On a successful run (`held=0`, UMH confirmed) the payload exits and leaves
  no holder behind.
- `KEEP_PANIC_ON_WARN_OFF`: no `panic_on_warn` re-arm, no stale-node walk.
- App side: quiet gate (uptime ≥ 300 s, 1-min load ≤ 8, forced at 600 s), one run per boot
  (`boot_id` marker), early success on `KSU_LOADED`, payload exec from the KDP-tested
  `/data/local/tmp` path.

## Features

- Material 3 Compose UI (English / Korean, follows the system locale)
- Live root badge — detects the loaded KernelSU module every few seconds
- Confirmation dialog before every run; **re-root** button stays available
- **Auto-root after reboot** — boot receiver → WorkManager chain that waits for Shizuku, then
  runs the chain headless with progress notifications; a failed run disables the option itself
  (boot-loop protection)
- Quiet gate and one-run-per-boot lock are enforced in the Shizuku service, not only in the UI
- The exploit payload is compiled automatically by Gradle

## Requirements

1. **Shizuku** (this fork is tested with Shizuku-Next, which keeps the original package and API)
   started through **Wireless debugging** so its UserService runs as shell (uid 2000).
   For auto-root, enable Shizuku's boot auto-start and grant its permission to SamTimer once.
2. **Samsung KernelSU v2.2 manager** (`me.weishu.kernelsu`) installed — `su` is only granted to
   apps the manager authorizes.

## Build

Linux / macOS:

```bash
./gradlew assembleDebug -PsamtimerTarget=a366e
# APK: app/build/outputs/apk/debug/app-debug.apk
```

Windows (the upstream repo ships no `gradlew.bat`):

```powershell
$env:JAVA_HOME="C:\Program Files\Java\jdk-17"
$env:ANDROID_HOME="$env:LOCALAPPDATA\Android\Sdk"
$env:ANDROID_NDK_HOME="C:\android-ndk-r27c"
java -classpath gradle\wrapper\gradle-wrapper.jar org.gradle.wrapper.GradleWrapperMain `
    assembleDebug -PsamtimerTarget=a366e
```

- `-PsamtimerTarget=a366e` compiles the A366E profile. Without it the Gradle task builds the
  upstream e1s profile; both compile.
- `app/src/main/cpp/timer.c` is compiled into `app/src/main/jniLibs/arm64-v8a/libtimer.so` by
  the `buildPayload` task. `libksud_sam22.so` and `libmntexec.so` are prebuilt and committed.
- NDK is auto-detected: `ANDROID_NDK_HOME` → `local.properties` (`ndk.dir`) → SDK `ndk/` →
  `~/android-ndk-r27c`. Windows and Linux NDK hosts are handled.
- `compileSdk` is 35 (the app targets 34). The build needs JDK 17.

## Usage

1. Start Shizuku (Wireless debugging), open SamTimer, grant Shizuku access.
2. Tap **Root now** → confirm.
3. The service waits for a quiet window (uptime ≥ 5 min, load ≤ 8; forced at 10 min),
   then runs the exploit. A run takes ~15 s to load the module; the gate usually starts in
   6–10 minutes.
4. When it succeeds, the **Samsung KernelSU manager** shows Working / Jailbreak mode; grant
   `su` to your apps there.
5. Root is cleared on reboot. Re-run after each boot or enable auto-root.

### If the plant misses

The exploit parks with the stale timer node held. Never kill the parked payload
while the system is running. A normal reboot usually clears it; if the phone hangs on shutdown,
hard-reset (Volume Down + Power, ~10 s). Do not start a second run in the same boot.

## Troubleshooting

- **“Cannot check”** — Shizuku permission has not been granted yet, or the UserService is bound
  to a different `shizuku_server` instance. Make sure exactly one `shizuku_server` process is
  running, then re-grant.
- **16 KB page-size warning** — informational on this device: the A366E kernel is `-4k`.
  The payload and helper are 4 KB-aligned; the prebuilt Samsung ksud cannot be re-aligned.
- **Watchdog reset / black screen after a run** — the UMH publish/cleanup race was lost. The
  phone hard-resets itself; no persistent damage. Boot clean and retry.
- **`su` not found** — the module is live but the manager has not allowlisted the shell/app UID.
  Grant it in the Samsung KernelSU manager.
- **Gradle: “Failed to create MD5 hash … Program.class as it does not exist”** — a corrupted
  Kotlin DSL script cache. Delete `~/.gradle/caches/<gradle-version>/kotlin-dsl` and rebuild.

## Chain

1. `timer.c` triggers the CVE-2026-98260 UAF (non-leader `exec()` vs `de_thread()`), reclaims the
   freed timer slab with an order-1 spray and derives the KASLR slide from the timer call site.
2. The `timerqueue_del`/`rb_erase` write repoints `pipe->bufs`, giving a stable kernel read/write
   through a user-page pipe buffer.
3. It reads `system_unbound_wq` → `dfl_pwq` → `worker_pool`, then links a fake work item whose
   `func` is `call_usermodehelper_exec_work` and whose data is a forged `subprocess_info`.
4. The kernel runs `/system/bin/sh /data/local/tmp/samtimer/umh_action.sh` as root
   (`u:r:kernel:s0`, SELinux permissive for the helper). The script binds `mntexec` over
   `/system/bin/logcat`; `mntexec` unshares the mount namespace, binds `ksud_sam22` over
   `/system/bin/init` and execs it as `init`.
5. Samsung ksud runs `late-load --kmi android15-6.6 --package-name me.weishu.kernelsu`, the
   `kernelsu` module becomes Live and the manager can grant `su`.

## Notes

- The offsets are for **A366EXXUCDZIF** only. A different build needs its own profile.
- The exploit is probabilistic: two runs succeeded on this firmware; misses park (safe hard
  reset), and the UMH publish race can rarely end in a watchdog reset.
- `CONFIG_MODULE_SIG_FORCE` is not set, so the Samsung ksud's module loads without a
  boot-image patch. The bootloader remains locked (`ro.boot.flash.locked=1`, verified boot green).
- Do not write `defex_features` (`0xffffffc0817de7dc`): it lives in `.data..ro_after_init` and
  writing it oopses the kernel.

## Credits

- [yoro1836/SamTimer](https://github.com/yoro1836/SamTimer) — upstream app and exploit.
- [CVE-2026-98260-aurora](https://github.com/YuKongA/CVE-2026-98260) — timer LPE port.
- [kzktor/ic-timer-lpe](https://github.com/kzktor/ic-timer-lpe), [TimerRoot](https://github.com/xxTurborocketxx/TimerRoot) —
  the UAF/UMH/KernelSU work this port learned from.
- [KernelSU](https://github.com/tiann/KernelSU) and the Samsung-patched `samsung-v2.2` ksud.
- Linux kernel timer maintainers for the CVE-2026-98260 fix
  (`exec: Cleanup POSIX timers right after de_thread()`).

## About

One-tap Android root for the Samsung Galaxy A36 5G (SM-A366E), built around the
CVE-2026-98260 timer exploit.

