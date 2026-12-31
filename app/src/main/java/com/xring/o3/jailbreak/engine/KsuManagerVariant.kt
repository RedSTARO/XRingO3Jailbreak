package com.xring.o3.jailbreak.engine

/**
 * 管理器只有官方 KernelSU 一种（SukiSU / KernelSU Next / 7kimisu / SukiSU Nova
 * 已移除）。各方案的模块 .ko / ksufd .ko / 管理器 APK 仍各自独立；偏移与符号表
 * 按官方模块标定，exploit 二进制各编一份（98260 / 99491 / 64560），143204 共用
 * 一条链与影子表加载器、只换模块文件。用户可添加自定义 .ko 替换内置模块
 * （见 engine/CustomModule.kt）。
 */
enum class KsuManagerVariant(
    val key: String,
    val displayName: String,
    val moduleAsset: String,
    val managerAsset: String,
    val ksufdAsset: String,
    val managerPackage: String,
    val managerVersion: String,
    val note: String,
) {
    KERNELSU(
        key = "kernelsu",
        displayName = "KernelSU",
        moduleAsset = "kernelsu-lhasa.ko",
        managerAsset = "kernelsu-manager.apk",
        ksufdAsset = "ksufd.ko",
        managerPackage = "me.weishu.kernelsu",
        managerVersion = "3.3.2",
        note = "官方版，兼容性最好",
    ),
}
