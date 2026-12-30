# native/ —— XRingO3 临时 root 提权 helper 构建

用 NDK clang 交叉编译三个 CVE 方案的全部用户态可执行文件。可重复执行：

```bash
sh native/build.sh                      # 默认 NDK：/home/redstar/Android/Sdk/ndk/29.0.14206865
NDK=/path/to/ndk sh native/build.sh     # 或显式指定
```

产物全部落在 `native/out/arm64-v8a/`。源文件出处与资产差异见 `SOURCES.md`。

## 工具链

- NDK：`/home/redstar/Android/Sdk/ndk/29.0.14206865`
- 编译器：`toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android35-clang`
  （Android clang 21.0.0，NDK r29 (14206865)；x86_64 宿主经 binfmt 模拟运行，
  aarch64 宿主亦可用）
- 所有产物均为 **statically linked**（README 要求的 static 优先，全部成功，无动态回退）。

## 产物清单（13 件，全部 ELF 64-bit ARM aarch64 executable / static）

| 产物 | 大小 (B) | 方案 |
|---|---|---|
| `xr98260-kernelsu` | 2316400 | CVE-2026-98260，KernelSU（默认分支，无分支宏） |
| `xr98260-sukisu` | 2316400 | CVE-2026-98260，SukiSU（`-DKSU_BRANCH_SUKISU`） |
| `xr98260-ksunext` | 2316400 | CVE-2026-98260，KernelSU Next（`-DKSU_BRANCH_KSUNEXT`） |
| `xr98260-7kimisu` | 2316400 | CVE-2026-98260，7kimisu（`-DKSU_BRANCH_7KIMISU`） |
| `xr98260-nova` | 2316400 | CVE-2026-98260，SukiSU Nova（`-DKSU_BRANCH_NOVA`） |
| `xr99491-kernelsu` | 2169440 | CVE-2026-99491，KernelSU |
| `xr99491-sukisu` | 2169440 | CVE-2026-99491，SukiSU |
| `xr99491-ksunext` | 2169440 | CVE-2026-99491，KernelSU Next |
| `xr99491-7kimisu` | 2169440 | CVE-2026-99491，7kimisu |
| `xr99491-nova` | 2169440 | CVE-2026-99491，SukiSU Nova |
| `xr143204-umh` | 2321528 | CVE-2026-143204，UMH 链引擎（原 `libexploit_umh.so`） |
| `xr143204-helper` | 2176368 | CVE-2026-143204，UMH root helper（原 `libviolinhelper.so`） |
| `xr143204-ksuloader` | 2170944 | CVE-2026-143204，影子表 KSU 加载器（原 `libksuloader.so`） |

**99491 五分支不是同一二进制**：参考仓库 jniLibs 五件预编译 md5 互不相同
（`8994cee0` / `543c112c` / `0185779d` / `fc0c51f7` / `c2d452c1`），变体差异全部经
`-DKSU_DISPLAY_NAME` / `-DKSU_MODULE_PATH` 编译期传入（ksufd 路径五变体统一为
`/data/local/tmp/ksufd.ko`，App 按变体换内容）。本地构建同样产出五个互不相同的
二进制，故五份全产，未合并。

## 构建命令（与 build.sh 一致，选项照抄各参考仓库）

### 98260（源：`src/98260/exploit-98260.c` + 同目录 `ksu_symbols.inc`、`race_98260.inc`）

```bash
CC=.../aarch64-linux-android35-clang
# KernelSU（默认分支）
$CC -O2 -static -DKSU_DEFUSE_DISPATCHER -DKSU_NO_ALIAS_PATCH -o xr98260-kernelsu src/98260/exploit-98260.c
# 其余四分支各加一个宏（不能加 -lpthread，README 明确）
$CC -O2 -static -DKSU_DEFUSE_DISPATCHER -DKSU_NO_ALIAS_PATCH -DKSU_BRANCH_SUKISU  -o xr98260-sukisu  src/98260/exploit-98260.c
$CC -O2 -static -DKSU_DEFUSE_DISPATCHER -DKSU_NO_ALIAS_PATCH -DKSU_BRANCH_KSUNEXT -o xr98260-ksunext src/98260/exploit-98260.c
$CC -O2 -static -DKSU_DEFUSE_DISPATCHER -DKSU_NO_ALIAS_PATCH -DKSU_BRANCH_7KIMISU -o xr98260-7kimisu src/98260/exploit-98260.c
$CC -O2 -static -DKSU_DEFUSE_DISPATCHER -DKSU_NO_ALIAS_PATCH -DKSU_BRANCH_NOVA    -o xr98260-nova    src/98260/exploit-98260.c
```

源码中还有第六分支 `KSU_BRANCH_BACKSLASHXX`（bsx.ko，靠 init_module 钩子工作），
不在五个方案内，未构建。

### 99491（源：`src/99491/xr99491.c`，自包含）

```bash
$CC -O2 -static -DKSU_DISPLAY_NAME='"KernelSU"'      -DKSU_MODULE_PATH='"/data/local/tmp/kernelsu-violin.ko"' -DKSUFD_MODULE_PATH='"/data/local/tmp/ksufd.ko"' -o xr99491-kernelsu src/99491/xr99491.c
$CC -O2 -static -DKSU_DISPLAY_NAME='"SukiSU"'        -DKSU_MODULE_PATH='"/data/local/tmp/sukisu-violin.ko"'   -DKSUFD_MODULE_PATH='"/data/local/tmp/ksufd.ko"' -o xr99491-sukisu   src/99491/xr99491.c
$CC -O2 -static -DKSU_DISPLAY_NAME='"KernelSU Next"' -DKSU_MODULE_PATH='"/data/local/tmp/ksunext-violin.ko"'  -DKSUFD_MODULE_PATH='"/data/local/tmp/ksufd.ko"' -o xr99491-ksunext  src/99491/xr99491.c
$CC -O2 -static -DKSU_DISPLAY_NAME='"7kimisu"'       -DKSU_MODULE_PATH='"/data/local/tmp/7kimisu-violin.ko"'  -DKSUFD_MODULE_PATH='"/data/local/tmp/ksufd.ko"' -o xr99491-7kimisu  src/99491/xr99491.c
$CC -O2 -static -DKSU_DISPLAY_NAME='"SukiSU Nova"'   -DKSU_MODULE_PATH='"/data/local/tmp/nova-violin.ko"'     -DKSUFD_MODULE_PATH='"/data/local/tmp/ksufd.ko"' -o xr99491-nova    src/99491/xr99491.c
```

（显示名/模块路径取自上游 `native/tools/build_variants.py` 的 VARIANTS 表；
上游该脚本引用的 `p6_ksu.c` 即本仓库的 `xr99491.c`，README 构建节同。）

### 143204（照抄上游 `native/appdomain_umh/build.sh`）

```bash
$CC -O2 -DPHONE_SAFE -static -Wall -Wno-unused-parameter -Wno-sign-compare \
    -Wno-unused-function -Wno-unused-variable -Wno-unused-const-variable \
    -Wno-unused-but-set-variable -pthread \
    -o xr143204-umh src/143204/appdomain_umh/uar_61821.c src/143204/appdomain_umh/profile.c
$CC -O2 -DPHONE_SAFE -static -Wall -o xr143204-helper src/143204/appdomain_umh/violin_ksu_helper.c
$CC -O2 -static -Wall -Wno-unused-function -o xr143204-ksuloader src/143204/p3_ksu_loader.c
```

umh 链带 `-pthread`（上游如此），helper 与 loader 不带。三个二进制互相不链接：
App 用 ProcessBuilder 起 `xr143204-umh`，UMH exec `xr143204-helper`，helper 再
execv 同目录的 `libksuloader.so`（App 集成时须把 loader 以该原名放在 helper 同目录，
见下）。GPL-2.0-only（appdomain_umh 两件产物）与 Apache-2.0（loader）仅跨进程聚合。

## 验证结果

`file` 校验（全部产物）：

```
ELF 64-bit LSB executable, ARM aarch64, version 1 (SYSV), statically linked,
for Android 35, built by NDK r29 (14206865), with debug_info, not stripped
```

试跑（主机 aarch64 直接运行 + adb 设备端 `emulator-5554`，内核均为
`6.1.157-android14-11-g14047afecd8b-ab16012876`，非目标 `6.18.21-android17-5-*`，
故门禁拒绝属预期；不要求提权成功）：

| 二进制 | 运行方式 | 结果 |
|---|---|---|
| `xr98260-kernelsu` | 无参 / `--run`（主机与 adb 设备端） | `ENTRY_GATE` + usage；`--run` 打印 `TARGET_PROFILE_GATE_FAIL fingerprint=...`，exit 2（内核不符门禁）。设备端 fingerprint=`Xiaomi/shennong/...:17/...OS4.0.2.0.XNBCNXM` |
| `xr99491-kernelsu` | `--run`（主机） | `PHASE START` → uid 打印 → `挂 slide 探针失败`（uid=1000 无 tracefs kprobe 权限，预期）→ `KSU_STATE FAIL`，exit 1 |
| `xr143204-umh` | `--check --profile uar_profile.json`（主机） | `PROFILE_RUNTIME_FAILED profile release 6.18.21-android17-5-g284297031c53-abogki553682993-4k does not match running 6.1.157-android14-11-...`，exit 1 —— profile 运行时校验生效 |
| `xr143204-helper` | marker 路径参数（主机） | 跑完全流程：`KSU_HELPER_START` → `MODULE_LIVE_BEFORE=1 kernelsu ... Live` → `ROOT_KEEPER=held` → `SLIDE_READ_FAIL` → `RESULT=KSU_NOT_LIVE` → `KSU_HELPER_DONE`，exit 1（主机无 UMH/slide 前置，预期）。注意其日志写 marker 文件（mmap），stdout 被重定向 /dev/null |
| `xr143204-ksuloader` | 无参（主机与 adb 设备端） | `usage: <bin> <slide_hex> [ksu.ko] [ksufd.ko]`，exit 2 |

关于 exit 32/33：那是 **App 侧脚本门禁**约定（三个参考仓库 MainActivity.kt 生成的
shell 脚本 `exit 32`=内核不符、`exit 33`=机型不符）。native 二进制自身门禁退出码：
98260 profile gate `exit 2`；143204 `PROFILE_RUNTIME_FAILED` → `exit 1`。

与参考仓库 jniLibs 出厂件对比：md5 均不同、尺寸恒定差 -160 B（参考构建在 Windows
宿主完成，见 SOURCES.md 末节）；源码与编译选项一致，行为等价。

## 与 App 集成

Android 以 `.so` 形式打包可执行文件：App 把 `native/out/arm64-v8a/` 的产物按
`lib<name>.so` 命名放进 `app/src/main/jniLibs/arm64-v8a/`，例如：

```
out/arm64-v8a/xr98260-kernelsu   →  jniLibs/arm64-v8a/libxr98260-kernelsu.so
out/arm64-v8a/xr143204-umh       →  jniLibs/arm64-v8a/libxr143204-umh.so
...
```

运行时以 `ProcessBuilder` 从 `nativeLibraryDir` 直接 exec（静态链接，无 linker
依赖；参考仓库 99491 README：`/data/local/tmp` 在部分 SELinux 域不可执行，
jniLibs 解压目录可执行，故随 APK 分发）。

注意事项：

1. **143204 三件套的目录约定**：`xr143204-helper` 启动后按自身所在目录找
   `libksuloader.so`，并按 marker 路径同目录找 `kernelsu-violin.ko` / `ksufd.ko`。
   App 须把 helper、loader（原名 `libksuloader.so`）放同一可执行目录，并把当轮
   变体的 `.ko` 投到 marker 同目录。
2. **`uar_profile.json` 必需**：`xr143204-umh` 运行时读 `/data/local/tmp/uar_profile.json`
   （env `CVE143204_PROFILE` 可覆盖），App 提权前从 assets 投递。
3. **ksufd 按方案取对应资产**（98260 / 99491 / 143204 三套不可混用，见 SOURCES.md
   差异表）；99491 与 143204 链的 ksufd 设备路径统一 `/data/local/tmp/ksufd.ko`。
4. **运行身份**：99491 链须以 uid=2000（shell）启动，不能 `su -c` 代跑（KASLR
   泄漏靠 tracefs kprobe，root 建的探针 shell 打不开）；143204 链在 App 自身
   `untrusted_app` 域运行，无需 Shizuku/ADB。
5. 资产已在 `native/assets/`（28 件）：5 方案模块 + 5 管理器 APK + 4 ksud +
   3 套 ksufd + `uar_profile.json`。

## 目录结构

```
native/
├─ build.sh          一键构建（可重复执行；POSIX sh，无需 bash 特性）
├─ SOURCES.md        源文件/资产出处、commit、md5 差异表
├─ README.md         本文件
├─ src/
│  ├─ 98260/         exploit-98260.c + ksu_symbols.inc + race_98260.inc
│  ├─ 99491/         xr99491.c
│  └─ 143204/        appdomain_umh/{uar_61821.c,race_61821.inc,profile.c,profile.h,violin_ksu_helper.c} + p3_ksu_loader.c
├─ out/arm64-v8a/    13 件产物（构建生成）
└─ assets/           28 件 App 资产
```

内核模块（`ksufd.c`、`kernelsu-*.ko` 等）不在本目录构建：98260/99491 的 ksufd.ko
按各自 README 的 kcfi/bti 选项另编（偏移随方案不同），出厂件已随 assets 提供。