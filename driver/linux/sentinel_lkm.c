// SPDX-License-Identifier: GPL-2.0
/*
 * Sentinel AV Linux kernel module (sentinel_lkm) - v1, companion to the
 * Windows driver (../sentinel.c) and the userspace agent (`sentinel-av
 * driver` on Linux, src/driver.rs).
 *
 * Mechanisms:
 *   - kretprobe on do_sys_openat2(): for opens with O_EXEC intent, ask the
 *     userspace agent for a verdict over NETLINK unit 31 and veto the open
 *     (-EPERM) on "block". Serialized with a mutex in v1 (documented
 *     limitation: verdict waits are one-at-a-time, 3 s timeout, fail-open
 *     when no agent is connected, fail-closed for exec opens on timeout).
 *   - sched_process_exec tracepoint: non-blocking process notifications;
 *     the agent kills the pid itself if the image is malicious.
 *   - netfilter LOCAL_OUT hook: drops outbound traffic to IPv4 addresses
 *     pushed by the agent ("SAIP ..."). IPv6 is a TODO.
 *
 * Text protocol on NETLINK unit 31 (payload of nlmsg, type 0):
 *   kernel -> agent : "SAEV id=<n> type=<exec|proc> pid=<n> path=<path>"
 *   agent  -> kernel: "SAVD id=<n> verdict=<allow|block|quarantine>"
 *                     "SAIP <ipv4> [<ipv4> ...]"   (replace blocklist)
 *                     "SAPING"                     (connectivity check)
 *   kernel -> agent : "SAPONG"
 *
 * Build:  make -C /lib/modules/$(uname -r)/build M=$PWD modules
 *         (needs matching kernel headers installed)
 * Load:   sudo insmod sentinel_lkm.ko
 *         sentinel-av driver        (agent, in another shell)
 * Unload: sudo rmmod sentinel_lkm
 *
 * NOTE: not compiled in the development sandbox (no matching kernel
 * headers there). Expect minor API adjustments on newer kernels
 * (do_sys_openat2 signature / tracepoint args are the usual suspects).
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/netlink.h>
#include <linux/skbuff.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/completion.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/path.h>
#include <linux/dcache.h>
#include <linux/ip.h>
#include <linux/netfilter.h>
#include <linux/inet.h>
#include <linux/tracepoint.h>
#include <trace/events/sched.h>

#define SA_NETLINK_UNIT 31
#define SA_MAX_IPS 2048
#define SA_VERDICT_TIMEOUT_MS 3000

static struct sock *sa_nl_sock;
static u32 sa_agent_portid;
static u32 sa_next_id = 1;
static bool sa_agent_present;
static DEFINE_MUTEX(sa_verdict_lock);    /* serializes blocking verdicts (v1) */
static struct completion sa_verdict_done;
static u32 sa_pending_id;
static int sa_pending_verdict;          /* 0=none 1=allow 2=block 3=quarantine */
static u32 sa_blocked_ips[SA_MAX_IPS];
static unsigned int sa_ip_count;
static DEFINE_SPINLOCK(sa_ip_lock);

/* ---------------- netlink plumbing ---------------- */

static void sa_nl_send(const char *text)
{
    struct sk_buff *skb;
    void *data;
    size_t len = strlen(text) + 1;

    if (!sa_nl_sock)
        return;
    skb = nlmsg_new(len, GFP_KERNEL);
    if (!skb)
        return;
    data = nlmsg_put(skb, 0, 1, 0, len, 0);
    if (!data) {
        nlmsg_free(skb);
        return;
    }
    memcpy(data, text, len);
    if (sa_agent_portid)
        netlink_unicast(&init_net, skb, sa_agent_portid, MSG_DONTWAIT);
    else
        netlink_broadcast(sa_nl_sock, skb, 0, 0, GFP_KERNEL);
}

static bool sa_parse_token(const char *buf, const char *key,
                           char *out, size_t out_sz)
{
    const char *p = strstr(buf, key);
    size_t klen = strlen(key);
    size_t n = 0;

    if (!p)
        return false;
    p += klen;
    while (p[n] && p[n] != ' ' && p[n] != '\t' && p[n] != '\n' &&
           n + 1 < out_sz)
        n++;
    memcpy(out, p, n);
    out[n] = '\0';
    return true;
}

static void sa_nl_input(struct sk_buff *skb)
{
    struct nlmsghdr *nlh = nlmsg_hdr(skb);
    char *payload;
    size_t plen;

    if (nlh->nlmsg_len < NLMSG_HDRLEN)
        return;
    payload = nlmsg_data(nlh);
    plen = nlmsg_len(nlh) - NLMSG_HDRLEN;
    if (plen == 0)
        return;
    if (plen >= 1024)
        plen = 1023;
    payload[plen] = '\0';

    /* Remember who the agent is (its netlink port id) for unicast replies. */
    sa_agent_portid = NETLINK_CB(skb).portid;
    sa_agent_present = true;

    if (strncmp(payload, "SAVD", 4) == 0) {
        char idbuf[32], vbuf[32];
        if (sa_parse_token(payload, "id=", idbuf, sizeof(idbuf)) &&
            sa_parse_token(payload, "verdict=", vbuf, sizeof(vbuf))) {
            u32 id = (u32)simple_strtoul(idbuf, NULL, 10);
            int verdict = 1;
            if (strncmp(vbuf, "block", 5) == 0)
                verdict = 2;
            else if (strncmp(vbuf, "quarantine", 10) == 0)
                verdict = 3;
            if (id == sa_pending_id) {
                sa_pending_verdict = verdict;
                complete(&sa_verdict_done);
            }
        }
    } else if (strncmp(payload, "SAIP", 4) == 0) {
        char *p = payload + 4;
        unsigned int count = 0;
        static u32 ips[SA_MAX_IPS];
        while (*p && count < SA_MAX_IPS) {
            char tok[64];
            unsigned int n = 0;
            while (*p == ' ' || *p == '\t')
                p++;
            if (!*p || *p == '\n')
                break;
            while (p[n] && p[n] != ' ' && p[n] != '\t' && p[n] != '\n' &&
                   n + 1 < sizeof(tok)) {
                tok[n] = p[n];
                n++;
            }
            tok[n] = '\0';
            p += n;
            if (in_aton(tok))
                ips[count++] = in_aton(tok);
        }
        spin_lock(&sa_ip_lock);
        memcpy(sa_blocked_ips, ips, count * sizeof(u32));
        sa_ip_count = count;
        spin_unlock(&sa_ip_lock);
        pr_info("SentinelAV: IP blocklist updated, %u entries\n", count);
    } else if (strncmp(payload, "SAPING", 6) == 0) {
        sa_nl_send("SAPONG");
    }
}

static struct netlink_kernel_cfg sa_nl_cfg = {
    .input = sa_nl_input,
};

/* ---------------- blocking exec/open via kretprobe ---------------- */

static int sa_send_event_and_wait(const char *type, pid_t pid,
                                  const char *path)
{
    char buf[1024];
    u32 id;
    long ret;

    if (!sa_agent_present)
        return 1; /* allow: transparent without agent */

    if (mutex_lock_interruptible(&sa_verdict_lock))
        return 1;

    id = sa_next_id++;
    sa_pending_id = id;
    sa_pending_verdict = 0;
    reinit_completion(&sa_verdict_done);

    scnprintf(buf, sizeof(buf), "SAEV id=%u type=%s pid=%d path=%s",
              id, type, pid, path ? path : "");
    sa_nl_send(buf);

    ret = wait_for_completion_timeout(&sa_verdict_done,
                                      msecs_to_jiffies(SA_VERDICT_TIMEOUT_MS));
    mutex_unlock(&sa_verdict_lock);

    if (ret == 0)
        return 2; /* timeout: fail closed for exec opens */
    return sa_pending_verdict;
}

/* Resolve a user filename to an absolute kernel path string (best effort). */
static void sa_resolve_path(const char __user *ufilename, char *out, size_t out_sz)
{
    char *name;
    struct path path;
    char *abs;

    out[0] = '\0';
    name = strndup_user(ufilename, PATH_MAX);
    if (IS_ERR(name))
        return;
    if (kern_path(name, LOOKUP_FOLLOW, &path) == 0) {
        abs = d_path(&path, out, out_sz);
        if (!IS_ERR(abs) && abs != out)
            memmove(out, abs, strlen(abs) + 1);
        path_put(&path);
    } else {
        strscpy(out, name, out_sz);
    }
    kfree(name);
}

struct sa_rp_data {
    int blocked;
};

/* do_sys_openat2(int dfd, const char __user *filename, struct open_how *how) */
static int sa_openat2_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sa_rp_data *data = (struct sa_rp_data *)ri->data;
    struct open_how how;
    char pathbuf[1024];
    int verdict;

    data->blocked = 0;

    if (!sa_agent_present)
        return 0;
    if (!regs->si) /* filename arg */
        return 0;
    if (!regs->dx) /* how arg */
        return 0;
    if (copy_from_user(&how, (const void __user *)regs->dx, sizeof(how)))
        return 0;
    if (!(how.flags & O_EXEC))
        return 0;

    sa_resolve_path((const char __user *)regs->si, pathbuf, sizeof(pathbuf));
    if (strstr(pathbuf, ".sentinel-av"))
        return 0;

    verdict = sa_send_event_and_wait("exec", task_pid_nr(current), pathbuf);
    if (verdict == 2 || verdict == 3)
        data->blocked = 1;
    return 0;
}

static int sa_openat2_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sa_rp_data *data = (struct sa_rp_data *)ri->data;
    long fd;

    if (!data->blocked)
        return 0;
    fd = regs->ax;
    if (fd >= 0) {
        struct fd f = fdget_raw((unsigned int)fd);
        if (f.file) {
            filp_close(f.file, NULL);
            fdput(f);
        }
    }
    regs->ax = -EPERM;
    return 0;
}

static struct kretprobe sa_openat2_kp = {
    .kp.symbol_name = "do_sys_openat2",
    .entry_handler = sa_openat2_entry,
    .handler = sa_openat2_ret,
    .data_size = sizeof(struct sa_rp_data),
    .maxactive = 64,
};

/* ---------------- process exec notifications ---------------- */

static void sa_on_process_exec(struct linux_binprm *bprm)
{
    char buf[1024];
    pid_t pid = task_pid_nr(current);

    if (!sa_agent_present || pid <= 1)
        return;
    scnprintf(buf, sizeof(buf), "SAEV id=0 type=proc pid=%d path=%s",
              pid, bprm && bprm->filename ? bprm->filename : "");
    sa_nl_send(buf);
}

/* ---------------- netfilter: outbound IP blocking ---------------- */

static unsigned int sa_nf_local_out(void *priv, struct sk_buff *skb,
                                    const struct nf_hook_state *state)
{
    struct iphdr *iph;
    unsigned int i;
    u32 dst;
    bool hit = false;

    (void)priv;
    (void)state;
    if (!skb)
        return NF_ACCEPT;
    iph = ip_hdr(skb);
    if (!iph)
        return NF_ACCEPT;
    dst = iph->daddr; /* network byte order, matches in_aton() */

    spin_lock(&sa_ip_lock);
    for (i = 0; i < sa_ip_count; i++) {
        if (sa_blocked_ips[i] == dst) {
            hit = true;
            break;
        }
    }
    spin_unlock(&sa_ip_lock);

    return hit ? NF_DROP : NF_ACCEPT;
}

static struct nf_hook_ops sa_nf_ops = {
    .hook = sa_nf_local_out,
    .pf = NFPROTO_IPV4,
    .hooknum = NF_INET_LOCAL_OUT,
    .priority = NF_IP_PRI_FILTER + 1,
};

/* ---------------- init / exit ---------------- */

static int __init sa_init(void)
{
    int ret;

    init_completion(&sa_verdict_done);

    sa_nl_sock = netlink_kernel_create(&init_net, SA_NETLINK_UNIT, &sa_nl_cfg);
    if (!sa_nl_sock) {
        pr_err("SentinelAV: netlink_kernel_create(%d) failed\n", SA_NETLINK_UNIT);
        return -ENOMEM;
    }

    ret = register_kretprobe(&sa_openat2_kp);
    if (ret < 0) {
        pr_err("SentinelAV: register_kretprobe(do_sys_openat2) failed: %d\n", ret);
        goto err_nl;
    }

    ret = register_trace_sched_process_exec(sa_on_process_exec);
    if (ret < 0)
        pr_warn("SentinelAV: sched_process_exec tracepoint failed: %d "
                "(continuing without process events)\n", ret);

    ret = nf_register_net_hook(&init_net, &sa_nf_ops);
    if (ret < 0)
        pr_warn("SentinelAV: nf_register_net_hook failed: %d "
                "(continuing without netfilter)\n", ret);

    pr_info("SentinelAV: module loaded (netlink %d)\n", SA_NETLINK_UNIT);
    return 0;

err_nl:
    netlink_kernel_release(sa_nl_sock);
    sa_nl_sock = NULL;
    return ret;
}

static void __exit sa_exit(void)
{
    unregister_trace_sched_process_exec(sa_on_process_exec);
    unregister_kretprobe(&sa_openat2_kp);
    nf_unregister_net_hook(&init_net, &sa_nf_ops);
    if (sa_nl_sock) {
        netlink_kernel_release(sa_nl_sock);
        sa_nl_sock = NULL;
    }
    pr_info("SentinelAV: module unloaded\n");
}

module_init(sa_init);
module_exit(sa_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Sentinel AV Project");
MODULE_DESCRIPTION("Sentinel AV kernel module: exec-open verdicts, process events, IPv4 egress blocking");
MODULE_VERSION("0.3.0");
