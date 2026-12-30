#!/bin/bash
# XRingO3Jailbreak —— native 提权 helper 构建脚本（可重复执行）。
#
# 用 NDK clang 交叉编译三个 CVE 方案的全部用户态可执行文件到
# native/out/arm64-v8a/（App 侧以 lib<name>.so 命名放进 jniLibs/arm64-v8a，
# 因为 Android 以 .so 形式打包可执行文件）。
#
# 用法：
#   sh native/build.sh            # 默认 NDK 路径
#   NDK=/path/to/ndk sh native/build.sh
#
# 编译选项来源（各参考仓库 README / 构建脚本）：
#   98260  : README「构建」节 —— -O2 -static -DKSU_DEFUSE_DISPATCHER
#            -DKSU_NO_ALIAS_PATCH，不能加 -lpthread；四分支各加分支宏。
#   99491  : README「构建」节 + native/tools/build_variants.py ——
#            -O2 -static，每变体传 -DKSU_DISPLAY_NAME / -DKSU_MODULE_PATH /
#            -DKSUFD_MODULE_PATH。五个变体二进制互不相同（md5 各异）。
#   143204 : native/appdomain_umh/build.sh —— 三个独立静态二进制，
#            umh 链带 -pthread；helper 与 loader 不带。
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
NATIVE="$ROOT/native"
SRC="$NATIVE/src"
OUT="$NATIVE/out/arm64-v8a"

NDK="${NDK:-/home/redstar/Android/Sdk/ndk/29.0.14206865}"
HOST_DIR="$NDK/toolchains/llvm/prebuilt/linux-x86_64"
CC="$HOST_DIR/bin/aarch64-linux-android35-clang"

if [ ! -x "$CC" ]; then
    echo "ERROR: clang wrapper not found: $CC" >&2
    exit 1
fi
mkdir -p "$OUT"

echo "== toolchain: $("$CC" --version | head -1)"
echo "== output:    $OUT"

# ---------------------------------------------------------------------------
# CVE-2026-98260 —— 五个方案共用 exploit-98260.c，分支宏决定模块路径/偏移。
# 不能加 -lpthread（README 明确）。
# ---------------------------------------------------------------------------
build_98260() {
    branch="$1"; shift
    echo "[98260] $branch"
    # shellcheck disable=SC2086
    "$CC" -O2 -static -DKSU_DEFUSE_DISPATCHER -DKSU_NO_ALIAS_PATCH $@ \
        -o "$OUT/xr98260-$branch" "$SRC/98260/exploit-98260.c"
}

build_98260 kernelsu
build_98260 sukisu   -DKSU_BRANCH_SUKISU
build_98260 ksunext  -DKSU_BRANCH_KSUNEXT
build_98260 7kimisu  -DKSU_BRANCH_7KIMISU
build_98260 nova     -DKSU_BRANCH_NOVA

# ---------------------------------------------------------------------------
# CVE-2026-64560 —— lhasa 专属，复用 98260 骨架（exploit-64560.c + race_64560.inc）。
# 与 98260 同引入 commit 谱系、不同竞态；分支宏与 98260 一致。
# ---------------------------------------------------------------------------
build_64560() {
    branch="$1"; shift
    echo "[64560] $branch"
    # shellcheck disable=SC2086
    "$CC" -O2 -static -DKSU_DEFUSE_DISPATCHER -DKSU_NO_ALIAS_PATCH $@ \
        -o "$OUT/xr64560-$branch" "$SRC/64560/exploit-64560.c"
}

build_64560 kernelsu
build_64560 sukisu   -DKSU_BRANCH_SUKISU
build_64560 ksunext  -DKSU_BRANCH_KSUNEXT
build_64560 7kimisu  -DKSU_BRANCH_7KIMISU
build_64560 nova     -DKSU_BRANCH_NOVA

# ---------------------------------------------------------------------------
# CVE-2026-99491 —— 五个方案共用 xr99491.c，变体差异全部经 -D 传入
# （显示名 + KSU 模块路径；ksufd 设备上统一落 /data/local/tmp/ksufd.ko）。
# 五个变体是五个不同的二进制（参考仓库 jniLibs 预编译件 md5 互不相同）。
# ---------------------------------------------------------------------------
build_99491() {
    key="$1"; disp="$2"; mod="$3"
    echo "[99491] $key"
    "$CC" -O2 -static \
        "-DKSU_DISPLAY_NAME=\"$disp\"" \
        "-DKSU_MODULE_PATH=\"/data/local/tmp/$mod\"" \
        '-DKSUFD_MODULE_PATH="/data/local/tmp/ksufd.ko"' \
        -o "$OUT/xr99491-$key" "$SRC/99491/xr99491.c"
}

build_99491 kernelsu "KernelSU"      kernelsu-violin.ko
build_99491 sukisu   "SukiSU"        sukisu-violin.ko
build_99491 ksunext  "KernelSU Next" ksunext-violin.ko
build_99491 7kimisu  "7kimisu"       7kimisu-violin.ko
build_99491 nova     "SukiSU Nova"   nova-violin.ko

# ---------------------------------------------------------------------------
# CVE-2026-143204 —— 三个独立静态二进制（纯 app 域 UMH 链）。
# 选项照抄 native/appdomain_umh/build.sh：
#   libexploit_umh  <- appdomain_umh/uar_61821.c + appdomain_umh/profile.c
#                      （-DPHONE_SAFE -pthread；GPL-2.0-only）
#   libviolinhelper <- appdomain_umh/violin_ksu_helper.c（GPL-2.0-only）
#   libksuloader    <- p3_ksu_loader.c（独立可执行程序，helper 经 execv 调用，
#                      不静态链入任何 GPL 代码；Apache-2.0）
# ---------------------------------------------------------------------------
echo "[143204] umh chain engine"
"$CC" -O2 -DPHONE_SAFE -static -Wall \
    -Wno-unused-parameter -Wno-sign-compare \
    -Wno-unused-function -Wno-unused-variable -Wno-unused-const-variable \
    -Wno-unused-but-set-variable \
    -pthread \
    -o "$OUT/xr143204-umh" \
    "$SRC/143204/appdomain_umh/uar_61821.c" \
    "$SRC/143204/appdomain_umh/profile.c"

echo "[143204] UMH root helper"
"$CC" -O2 -DPHONE_SAFE -static -Wall \
    -o "$OUT/xr143204-helper" \
    "$SRC/143204/appdomain_umh/violin_ksu_helper.c"

echo "[143204] shadow-table KSU loader"
"$CC" -O2 -static -Wall -Wno-unused-function \
    -o "$OUT/xr143204-ksuloader" \
    "$SRC/143204/p3_ksu_loader.c"

# ---------------------------------------------------------------------------
echo "== done. artifacts:"
ls -l "$OUT"
