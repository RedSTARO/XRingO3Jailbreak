package com.xring.o3.jailbreak.engine

/**
 * KernelSU 系管理器分支。每个分支是独立的模块 .ko / ksufd .ko / ksud / 管理器 APK；
 * 偏移与符号表都不同（写错不会报错只会静默打偏），所以 exploit 二进制按分支各编一份
 * （98260 / 99491），143204 则共用一条链与影子表加载器、只换模块文件。
 */
enum class KsuManagerVariant(
    val key: String,
    val displayName: String,
    val moduleAsset: String,
    val managerAsset: String,
    val ksufdAsset: String,
    val ksudAsset: String?,
    val managerPackage: String,
    val managerVersion: String,
    val note: String,
) {
    KERNELSU(
        key = "kernelsu",
        displayName = "KernelSU",
        moduleAsset = "kernelsu-violin.ko",
        managerAsset = "kernelsu-manager.apk",
        ksufdAsset = "ksufd.ko",
        ksudAsset = null,
        managerPackage = "me.weishu.kernelsu",
        managerVersion = "3.3.2",
        note = "官方版，兼容性最好",
    ),
    SUKISU(
        key = "sukisu",
        displayName = "SukiSU",
        moduleAsset = "sukisu-violin.ko",
        managerAsset = "sukisu-manager.apk",
        ksufdAsset = "ksufd-sukisu.ko",
        ksudAsset = "ksud-sukisu",
        managerPackage = "com.sukisu.ultra",
        managerVersion = "4.3.0",
        note = "SukiSU 分支，功能最多",
    ),
    KSUNEXT(
        key = "ksunext",
        displayName = "KernelSU Next",
        moduleAsset = "ksunext-violin.ko",
        managerAsset = "ksunext-manager.apk",
        ksufdAsset = "ksufd-ksunext.ko",
        ksudAsset = "ksud-ksunext",
        managerPackage = "com.rifsxd.ksunext",
        managerVersion = "3.4.2",
        note = "Next 分支，功能更多",
    ),
    SEVENK(
        key = "7kimisu",
        displayName = "7kimisu",
        moduleAsset = "7kimisu-violin.ko",
        managerAsset = "7kimisu-manager.apk",
        ksufdAsset = "ksufd-7kimisu.ko",
        ksudAsset = "ksud-7k",
        managerPackage = "com.sevenk.core",
        managerVersion = "2.30",
        note = "含 adb_root / sulog 等自定义特性",
    ),
    NOVA(
        key = "nova",
        displayName = "SukiSU Nova",
        moduleAsset = "nova-violin.ko",
        managerAsset = "nova-manager.apk",
        ksufdAsset = "ksufd-nova.ko",
        ksudAsset = "ksud-nova",
        managerPackage = "com.sukisu.nova",
        managerVersion = "3.0.0",
        note = "SukiSU 改名后的版本，带内置 Zygisk",
    ),
}
