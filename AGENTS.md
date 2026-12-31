# AGENTS.md — XRingO3Jailbreak

面向 AI 代理与协作者的工作规范。本文件是仓库的"协作契约"，改动代码前后都应遵守。

## 项目概述

**XRingO3Jailbreak** 是一个面向玄戒（Xring）O3 家族（当前仅 lhasa）的**原生 Android 临时 root 提权应用**。

- 目标设备：Xiaomi 18 Fold (lhasa) · 玄戒 O3。
- 内核：`6.18.21-android17-5-*`（Android 17 / SDK 37）。
- 原理（来自 session-28ca9b33 对 lhasa100 的分析）：**运行时内核漏洞利用 + 热加载内核模块**，不是刷 boot 镜像、也不是 Magisk/KernelSU 常驻补丁，因此**重启即失效**（临时 root）。
- 提权链 `P1 → P2 → P3`：
  - **P1** 测量内核地址（KASLR slide），固定受控页 `P`。
  - **P2** 用受控写把 `selinux_state.enforcing` 从 1 减到 0（切换 permissive）。
  - **P3** 通过 UMH（`call_usermodehelper_exec_work`）拉起 root helper，热加载 KernelSU LKM（`kernelsu-*.ko` + `ksufd-*.ko` 影子系统调用表），随后恢复 SELinux Enforcing。
- UI：使用 [compose-miuix-ui/miuix](https://github.com/compose-miuix-ui/miuix)（`top.yukonga.miuix.kmp:miuix-ui`）。

## 三个 CVE 提权方案

应用必须支持三种可切换的提权方案，共享同一条 `P1→P2→P3` 利用链，差异只在漏洞原语、模块镜像、管理器与符号偏移：

| # | CVE | 漏洞原语 | 备注 |
|---|-----|----------|------|
| 1 | **CVE-2026-98260** | 玄戒 O1 家族一键 root | 最稳定，panic 概率最低；加载官方 KernelSU，可用自定义 .ko 替换。 |
| 2 | **CVE-2026-99491** | `wacom` HID 驱动 sibling use-after-free | 受控 8 字节内核写 → root + 宽容 SELinux；各方案共用同一利用链骨架。 |
| 3 | **CVE-2026-143204** | IPv6 TCP "Use-After-Rebirth" 角色切换 UAF | 悬垂 `sk_buff` → `cap_effective` 全开 root；panic 概率高于前两者。 |

管理器只有**官方 KernelSU** 一种（SukiSU / KernelSU Next / 7kimisu / SukiSU Nova 已移除）；
P3 加载的模块 .ko 允许被用户添加的**自定义 .ko** 替换（`engine/CustomModule.kt`，
ksufd 影子表与管理器 APK 仍为内置）。

## TODO

- [ ] **新增 CVE-2026-64560 方案**（2026-12-30 定，只面向玄戒 O3 / lhasa）：
  - 复用 98260 骨架：触发层参照 `native/src/98260/` 的定时器竞态脚手架，`P1→P2→P3` 链与管理器资产尽量共用。
  - 64560 与 98260 同引入 commit 谱系、不同竞态与不同修复（上游分别修于 6.18.41 与 6.18.54，6.18.21 均未修），可作为独立方案并存。
  - **先修 AbelDuan/O3 公开的 stage-2 崩溃**：cred 零写（UID 0）阶段崩在 `list_add` double-add（pstore 已公开 panic 原文；stage-1 permissive 在 lhasa 已稳定复现）。
  - 集成形态：`CveScheme` 增第四项 + `xr64560-*` PerVariant helper + `native/build.sh` 增构建函数；符号偏移按 lhasa build 单独计算。

## 提交规范（Conventional Commits）—— 强制要求

> **当完成一个或一组自洽的功能时，做一次 conventional commit。**

- 每完成**一个**自洽（self-contained / coherent）的功能单元，就提交一次，不要把多个不相关的功能攒到同一个 commit。
- 提交信息遵循 [Conventional Commits](https://www.conventionalcommits.org/zh-hans/v1.4.0/)：

  ```
  <type>(<scope>): <subject>

  <body（可选）>

  <footer（可选）>
  ```

- 常用 `type`：
  - `feat`：新功能（如新增一个 CVE 方案、新增一个 UI 页面）。
  - `fix`：缺陷修复。
  - `refactor`：重构（不改变外部行为）。
  - `docs`：文档（如本文件、README）。
  - `build`：构建系统 / 依赖（Gradle、miuix 版本）。
  - `chore`：杂项（脚本、CI、.gitignore）。
  - `test`：测试。
- `scope` 建议按模块取值：`ui`、`root`、`engine`、`cve98260`、`cve99491`、`cve143204`、`build`、`docs`。
- subject 使用祈使句、简短（≤ 72 字符）；body 说明"为什么"与"影响"，可分行。
- 示例：
  - `feat(cve99491): 接入 wacom HID sibling UAF 提权原语`
  - `feat(ui): 使用 miuix 搭建主题与首页`
  - `build(deps): 引入 top.yukonga.miuix.kmp:miuix-ui`
  - `docs(agents): 约定自洽功能粒度的 conventional commit`

### 提交粒度判定

- **应该单独提交**：一个可独立描述、可独立验证的功能闭环（例如"完成 P2 阶段 SELinux 切换"）。
- **不应拆分**：同一功能内部的小修小补（改个常量、补个日志）应并入该功能的 commit。
- **不应合并**：跨越两个明显不同模块/功能的工作应拆成多个 commit。

## 工程约定

- 语言：Kotlin；UI：Jetpack Compose + miuix；构建：Gradle（Kotlin DSL）。
- 包名：`com.xring.o3.jailbreak`（可按需调整）。
- 临时 root 的**易失性**必须在 UI 与文档中明示：重启后需重新提权。
- 所有偏移/符号表按目标内核 BTF 重算，运行前用 `uname -r` 严格校验，不符则 ABORT（内核不符 `exit 32`、机型不符 `exit 33`）。
- 提权在 App 自身 `untrusted_app` 域用 `ProcessBuilder` 启动原生 helper，无需 Shizuku / ADB。

## 参考

- 分析来源：session `session-28ca9b33-9f32-477a-ba15-a6d81628e911`（lhasa100 临时 root 原理）。
- 上游开源实现：[tiann/KernelSU](https://github.com/tiann/KernelSU)、[ChaYeWuu/xring-CVE-2026-98260-OS4.0](https://github.com/ChaYeWuu/xring-CVE-2026-98260-OS4.0)、[ChaYeWuu/XRING-CVE-2026-99491](https://github.com/ChaYeWuu/XRING-CVE-2026-99491)、[ChaYeWuu/XRING-CVE-2026-143204](https://github.com/ChaYeWuu/XRING-CVE-2026-143204)。
- UI 库：[compose-miuix-ui/miuix](https://github.com/compose-miuix-ui/miuix)。
