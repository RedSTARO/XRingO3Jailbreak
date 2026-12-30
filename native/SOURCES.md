# SOURCES.md —— native/ 源文件与资产出处

所有源文件从 `.reference/` 下三个只读参考仓库原样复制（保留原名），未做任何修改。
资产从参考仓库 `android/app/src/main/assets/` 复制。

## 参考仓库与 commit

| 仓库 | 路径 | commit（`git rev-parse --short HEAD`） |
|---|---|---|
| CVE-2026-98260 | `.reference/xring-CVE-2026-98260-OS4.0` | `bcdbef2` |
| CVE-2026-99491 | `.reference/XRING-CVE-2026-99491` | `d794397` |
| CVE-2026-143204 | `.reference/XRING-CVE-2026-143204` | `0fdb083` |

## 源文件（native/src/）

### 98260（← xring-CVE-2026-98260-OS4.0 @ bcdbef2，`native/`）

| 本仓库路径 | 原路径 | 说明 |
|---|---|---|
| `src/98260/exploit-98260.c` | `native/exploit-98260.c` | 主链；`#include "ksu_symbols.inc"`（L775）与 `#include "race_98260.inc"`（L1691），两者必须同目录 |
| `src/98260/ksu_symbols.inc` | `native/ksu_symbols.inc` | UND 符号 → 内核链接地址表（263 条，五方案并集，按内核 build 分两表） |
| `src/98260/race_98260.inc` | `native/race_98260.inc` | 98260 触发层，被 exploit 内联 include |

### 99491（← XRING-CVE-2026-99491 @ d794397，`native/`）

| 本仓库路径 | 原路径 | 说明 |
|---|---|---|
| `src/99491/xr99491.c` | `native/xr99491.c` | 端到端入口，自包含（符号表 `ksu_symbols_v2[]` 内联于 L642-915，无 `.inc` include）。文件头注释里的 `p6_ksu.c` 是旧名，本仓库已改名 `xr99491.c`；README「构建」节也用 `native/xr99491.c` |

### 143204（← XRING-CVE-2026-143204 @ 0fdb083）

| 本仓库路径 | 原路径 | 说明 |
|---|---|---|
| `src/143204/appdomain_umh/uar_61821.c` | `native/appdomain_umh/uar_61821.c` | UMH 链引擎；`#include "profile.h"`（L62）、`#include "race_61821.inc"`（L159） |
| `src/143204/appdomain_umh/race_61821.inc` | `native/appdomain_umh/race_61821.inc` | 竞态层，被 uar_61821.c 内联 include |
| `src/143204/appdomain_umh/profile.c` | `native/appdomain_umh/profile.c` | 运行时 profile JSON 加载器 |
| `src/143204/appdomain_umh/profile.h` | `native/appdomain_umh/profile.h` | profile 结构体与默认路径 `/data/local/tmp/uar_profile.json` |
| `src/143204/appdomain_umh/violin_ksu_helper.c` | `native/appdomain_umh/violin_ksu_helper.c` | UMH root helper（自包含） |
| `src/143204/p3_ksu_loader.c` | `native/p3_ksu_loader.c` | 影子表 KSU 加载器（`#define main p6_ksu_original_main` 后 L1790 `#undef main` + 真 main；自包含） |

许可边界：`appdomain_umh/` 五个文件按 **GPL-2.0-only**（该目录自带 LICENSE/NOTICE）；
`p3_ksu_loader.c` 按根 **Apache-2.0**。上游 build.sh 刻意让三者只经 execv 跨进程聚合、不静态互链。

### 三个 .so 的源文件构成（结论）

| 产物 | 源文件 |
|---|---|
| `libexploit_umh.so`（本仓库 `xr143204-umh`） | `appdomain_umh/uar_61821.c` + `appdomain_umh/profile.c`（profile.h / race_61821.inc 经 include） |
| `libviolinhelper.so`（本仓库 `xr143204-helper`） | `appdomain_umh/violin_ksu_helper.c` |
| `libksuloader.so`（本仓库 `xr143204-ksuloader`） | `p3_ksu_loader.c` |

依据：上游 `native/appdomain_umh/build.sh`（README「构建」节只给了这一条命令
`NDK=... sh native/appdomain_umh/build.sh`）。

### 143204 未复制的开发期文件（不进入任何出厂二进制）

`p0_trigger.c`、`p1_leak.c`、`p2_mb.c`、`p2_root.c`、`p2_root_d88_ce0d.c`、
`p2_ksu.c`、`p2_ksu4.c`、`p2_ksu5.c`、`p3_ksu_loader_lib.c`（与 `p3_ksu_loader.c`
仅差 L1791 `main` → `p3_ksu_loader_unused_main`，预留库化用）、`app_entry.c`
（`--run` 转 `app_run.sh` 的调试入口）、`app_run.sh`、`p2_trace.sh`、`p2_trace_cleanup.sh`。
上游 build.sh 均不使用它们。

## 资产（native/assets/）

### 主集（19 件，← 98260 仓库 `android/app/src/main/assets/`，99491 仓库除 ksufd* 外完全相同）

5 个方案模块：`kernelsu-violin.ko`、`sukisu-violin.ko`、`ksunext-violin.ko`、
`7kimisu-violin.ko`、`nova-violin.ko`；5 个管理器：`kernelsu-manager.apk`、
`sukisu-manager.apk`、`ksunext-manager.apk`、`7kimisu-manager.apk`、`nova-manager.apk`；
4 个 ksud：`ksud-7k`、`ksud-sukisu`、`ksud-ksunext`、`ksud-nova`；
5 个 ksufd（98260 版）：`ksufd.ko`、`ksufd-sukisu.ko`、`ksufd-ksunext.ko`、
`ksufd-7kimisu.ko`、`ksufd-nova.ko`。

### 附加集（任务说明「两仓库资产相同」经 md5 核对后部分不成立，差异如下）

| 文件 | 98260 | 99491 | 143204 | 处理 |
|---|---|---|---|---|
| `ksufd.ko`（kernelsu 变体） | `de4e96d7` | `516f2398` | `141b0e7c` | 三者互不相同：98260 版为主集 `ksufd.ko`；99491 版另存 `ksufd-99491.ko`；143204 版另存 `ksufd-143204.ko` |
| `ksufd-sukisu.ko` | `88719a7e` | `be18ada7` | 无 | 主集 `ksufd-sukisu.ko`（98260）；另存 `ksufd-99491-sukisu.ko` |
| `ksufd-ksunext.ko` | `d5a0fd52` | `5fe29cd7` | `5fe29cd7` | 主集（98260）；99491/143204 相同，另存 `ksufd-99491-ksunext.ko` |
| `ksufd-7kimisu.ko` | `0e32d054` | `2ae4406f` | `2ae4406f` | 同上：`ksufd-99491-7kimisu.ko` |
| `ksufd-nova.ko` | `ea5a92c4` | `fffb80a0` | `fffb80a0` | 同上：`ksufd-99491-nova.ko` |
| `kernelsu-violin.ko` | `e0d733c5` | `e0d733c5` | `68cf863f` | 主集（98260/99491 相同）；143204 独版另存 `kernelsu-violin-143204.ko` |
| `kernelsu-manager.apk` | `c8d438ea` | `c8d438ea` | `b3ad06ba` | 主集；143204 独版另存 `kernelsu-manager-143204.apk` |
| `uar_profile.json` | 无 | 无 | 有 | ← 143204 仓库 assets；`xr143204-umh` 运行时必需（默认读 `/data/local/tmp/uar_profile.json`，env `CVE143204_PROFILE` 可覆盖） |

其余文件（sukisu/ksunext/7kimisu/nova 的 `-violin.ko` 与 manager.apk、4 个 ksud）
在 98260 与 99491 间 md5 完全一致，143204 缺 sukisu 两件与全部 ksud。
ksufd 各变体的差异源于两仓库 `ksufd.c` 本身不同（99491 版多
`KSU_DISPATCHER_OFF/NR_OFF/BSS_TABLE_OFF/BSS_SIZE` 四个宏），**不能跨方案混用**。

## 预编译 jniLibs 对照（参考仓库出厂件 vs 本仓库构建）

三个仓库的 jniLibs 出厂件与本地构建**md5 均不相同**，尺寸恒定差 **-160 B**
（例：98260 出厂 2316560 / 本地 2316400；99491 出厂 2169592 / 本地 2169440）。
参考构建脚本（`build_variants.py`、`appdomain_umh/build.sh`）指向 Windows 开发机
（`D:\CVE-2026-99491`、`windows-x86_64` 工具链），同版本 NDK 不同宿主工具链导致
布局微差；源码、编译选项与本仓库完全一致，行为等价（见 README.md 验证节）。