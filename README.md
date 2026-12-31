# XRingO3Jailbreak

面向玄戒（Xring）O3 家族（lhasa）的**原生 Android 临时 root 提权应用**：运行时内核漏洞利用 + 热加载 KernelSU LKM，**重启即失效**，不刷 boot、不常驻补丁。

- 目标设备：Xiaomi 18 Fold (lhasa) · 玄戒 O3（O1 家族机型已移除；新机型代号补入 `engine/DeviceCompat.kt` 的 `SUPPORTED_DEVICES`）。
- 目标内核：`6.18.21-android17-5-*`（Android 17 / SDK 37）。
- 执行模型：**纯 app 域**——App 自身 `untrusted_app` 域内用 `ProcessBuilder` 直接启动 native helper，无 Shizuku、无 ADB。
- UI：[compose-miuix-ui/miuix](https://github.com/compose-miuix-ui/miuix)（`top.yukonga.miuix.kmp:miuix-ui` 0.9.5-rc07），全页面统一 **KernelSU 管理器风格**（主页绿钩等，见 `AGENTS.md`）。

原理分析来源：session `session-28ca9b33-9f32-477a-ba15-a6d81628e911`（lhasa100 临时 root 原理）；
上游开源实现见 `AGENTS.md` 参考节与 `native/SOURCES.md`。

## 三个 CVE 提权方案

共享同一条 `P1 → P2 → P3` 利用链，差异只在漏洞原语、模块镜像、管理器与符号偏移：

| # | CVE | 漏洞原语 | 备注 |
|---|-----|----------|------|
| 1 | **CVE-2026-98260** | POSIX 定时器竞态 UAF（`CLOCK_THREAD_CPUTIME_ID` × N + mprotect 争用 + `CLONE_VM` 兄弟进程） | 最稳定，panic 概率最低；加载官方 KernelSU，可用自定义 .ko 替换 |
| 2 | **CVE-2026-99491** | wacom HID 驱动 sibling UAF（touch + pad 双 uhid 设备），受控 8 字节内核写 | 各方案共用同一利用链骨架；KASLR 靠 tracefs kprobe，**native 侧要求 uid=2000（shell 域）**，app 域启动时由门禁报告 |
| 3 | **CVE-2026-143204** | IPv6 TCP "Use-After-Rebirth" 角色切换 UAF（悬垂 `sk_buff`） | `cap_effective` 全开 root；panic 概率高于前两者；纯 app 域完整跑通（UMH + 影子 syscall 表） |

管理器只有**官方 KernelSU** 一种（SukiSU / KernelSU Next / 7kimisu / SukiSU Nova 已移除）。
P3 加载的模块 .ko 允许被用户添加的**自定义 .ko** 替换（方案页「内核模块」卡选择；
文件复制到应用私有目录后在提权时替换内置模块，ksufd 影子表与管理器 APK 仍为内置）。

提权链（与 `AGENTS.md` 一致）：

- **P1** 测量内核地址（KASLR slide），固定受控页 `P`；
- **P2** 受控写把 `selinux_state.enforcing` 从 1 减到 0（切 permissive），派生 root cred；
- **P3** UMH（`call_usermodehelper_exec_work`）拉起 root helper，`finit_module` 热加载 `kernelsu-*.ko` + `ksufd-*.ko`（影子系统调用表，绕开只读 `.rodata`），随后恢复 SELinux Enforcing。

门禁：`uname -r` 与机型严格校验，不符 ABORT——内核不符 `exit 32`、机型不符 `exit 33`（App 层与 native 层双保险）。

## 工程结构

```
app/
├─ src/main/java/com/xring/o3/jailbreak/
│  ├─ MainActivity.kt            入口：状态持有、管理器安装、日志总线接线
│  ├─ engine/
│  │  ├─ CveScheme.kt            三方案元数据 + 资产名解析 + 阶段标记映射
│  │  ├─ KsuManagerVariant.kt    官方 KernelSU 管理器（唯一）
│  │  ├─ CustomModule.kt         自定义 .ko 模块的保存/读取
│  │  ├─ DeviceCompat.kt         内核/机型闸门与 exit 32/33
│  │  ├─ PrivilegeEngine.kt      纯 app 域编排（ProcessBuilder、pump、多轮重试）
│  │  ├─ StageTracker.kt         P1→P2→P3 状态机
│  │  ├─ RootProbe.kt            /proc/modules、SELinux 只读探测
│  │  └─ LogBus.kt               跨 Activity 日志总线
│  └─ ui/                        KernelSU 风格 miuix 界面（主页绿钩/方案/执行/设置）
├─ src/main/jniLibs/arm64-v8a/   6 件静态 arm64 helper（lib<name>.so 形式）
└─ src/main/assets/              官方 KernelSU 模块 .ko / ksufd / 管理器 APK / profile
native/
├─ build.sh                      一键重建全部 helper（NDK clang，静态链接）
├─ src/                          三方案 exploit 源码（出处见 SOURCES.md）
├─ assets/                       资产源库（8 件）
└─ SOURCES.md / README.md        出处、md5 差异表、集成约定
```

## 构建

```bash
# App（需要 JDK 21 + Android SDK platform 37.2）
export JAVA_HOME=<jdk21>
./gradlew :app:assembleDebug

# native helper（可选；jniLibs 已含预编译产物）
cd native && ./build.sh
```

## 已验证

- `assembleDebug` 通过；APK 含 6 件 jniLibs helper 与 8 件资产（官方 KernelSU 单管理器）。
- **自定义 .ko 模块**：方案页「内核模块」卡经系统文件选择器（SAF）添加，ELF 魔数与
  大小上限校验后原子落盘私有目录；提权 P3 以自定义模块替换内置官方 KernelSU 模块
  （ksufd 与管理器仍内置），「清除」回内置。编译通过，真机链路待验证。
- **lhasa 真机**（10.209.31.97:5555，2608BPX34C，Android 17 / SDK 37，内核
  `6.18.21-android17-5-gc3cd730ba182-abogki587179908-4k`）：装机后主页闸门放行、
  绿钩亮起（kernelsu/ksufd 在 shell 域均 Live；App 域因 SELinux 读不到
  `/proc/modules`，RootProbe 按 `/sys/module` 多源判定并披露来源）。
  已知限制：native 符号表尚未覆盖 `abogki587179908` build，三方案在该 build 上
  由原生门禁报告精确诊断（98260 `TARGET_PROFILE_GATE_FAIL`、143204
  `PROFILE_RUNTIME_FAILED`），待补表。
- **外观统一**（session-4b27527a 结论落地）：纯黑/纯白页面背景 + 悬浮灰卡片、
  状态卡圆环绿钩右下裁切、大标题顶栏、单色图标、蓝色主控件、浮动导航栏；
  模拟器与真机截图核对通过。
- **DeviceGallery 展示层移植**（session-81ae0746 模板并入主应用后删除临时模板）：
  外观模式（跟随系统/浅色/深色）实时换肤（浅色页/浅卡截图验证）、紧凑排列 /
  列表图标 / 存储概览展示开关、存储绿卡（圆环绿钩 + 进度条）、设备信息行
  （miuix 符号图标）、≥720dp 双栏并排各自滚动与紧凑顶栏（模拟器密度覆盖 200 验证）、
  执行页返回箭头 / CVE 副标题 / P1→P2→P3 进度 / 日志终端全路径截图验证。
- **控件全 MIUIx 原生化**（用户反馈修订）：删除自定义绘制控件——顶栏状态 chip、
  存储绿卡与存储概览开关；状态卡逐行移植 KernelSU 管理器 miuix `StatusCard`
  （已 root 绿底卡 + 右下遮挡圆环绿钩 + 左下 LKM 模式字；未安装 / 不符卡同构）；
  底栏改 KernelSU miuix `GlassNavigationBar`（带标签胶囊、悬浮居中：Scaffold
  bottomBar 会把底栏放在 x=0 且占位裁切内容，改 overlay + BottomCenter 居中，
  页面底部预留栏高使内容可滚到栏下）；返回按钮改 miuix
  `Symbol.Back` navigationIcon；方案/分支选择改 miuix `RadioButton`；阶段图标改
  MIUIx 符号；执行页结果横幅改 miuix 卡片（成功绿底 / 失败错误容器）。
  主页「开始提权」按钮删除（入口为状态卡与方案页提权按钮）；提权页全 miuix
  布局重设计：BasicComponent 摘要/阶段行、日志卡头部（行数 + 清空/复制）+
  Surface 深色终端容器。
  lhasa 真机截图核对：主页未提权卡、模拟已提权遮挡绿钩、方案页单选、执行页
  返回箭头与失败横幅、设置页（无存储开关）均通过。
- **启动图标**：深色底 + 绿环绿钩（替换整包复制自上游参考工程的动漫图标），
  五档密度 + 圆形变体齐备，桌面生效核对通过。
- 模拟器（emulator-5554，Android 17 / SDK 37 / arm64，内核 6.1.157-android14）：
  主页内核/机型不符卡片、系统信息卡、管理器状态卡、方案页三卡选择、执行页 P1/P2/P3 与日志终端、
  门禁拒绝（红色失败 chip + 终端 `[-]` 日志）均正常；「模拟已提权」开关下主页显示 KernelSU 风格绿钩。
- native helper 设备端试跑（子代理报告）：98260 门禁 `TARGET_PROFILE_GATE_FAIL` exit 2、
  99491 `PHASE START`→tracefs 探针门禁、143204 `PROFILE_RUNTIME_FAILED` exit 1——均符合非目标内核预期。

## 提交规范

见 `AGENTS.md`：每完成一个或一组自洽功能做一次 conventional commit。
