/*
 * Sentinel AV kernel driver — shared kernel/user ABI.
 *
 * This header is included by the kernel driver (sentinel.c) and mirrored
 * constant-for-constant by the userspace agent in src/driver.rs of
 * sentinel-av.exe. Keep the two in sync.
 *
 * Device:  \Device\SentinelAV   (symlink: \\.\SentinelAV)
 * All IOCTLs are METHOD_BUFFERED.
 */
#pragma once

/* UINT32/UINT64/UCHAR/WCHAR must be defined by the includer
 * (ntddk.h in kernel, windows.h in user mode). */

#define SA_DEVICE_TYPE 0x22u /* FILE_DEVICE_UNKNOWN */

#define SA_ACCESS_ANY 0u
#define SA_ACCESS_WRITE 2u /* FILE_WRITE_ACCESS */

/* CTL_CODE(dev, fn, method=0, access) = (dev<<16)|(access<<14)|(fn<<2)|method */
#define SA_CTL(fn, access) \
    (((SA_DEVICE_TYPE) << 16) | ((access) << 14) | ((fn) << 2) | 0u)

#define SA_IOCTL_GET_EVENT   SA_CTL(0x801, SA_ACCESS_ANY)   /* blocking read of SA_EVENT */
#define SA_IOCTL_VERDICT     SA_CTL(0x802, SA_ACCESS_WRITE) /* SA_VERDICT in */
#define SA_IOCTL_SET_IPS     SA_CTL(0x803, SA_ACCESS_WRITE) /* UINT32[] (host-order IPv4 as (a<<24)|(b<<16)|(c<<8)|d) */
#define SA_IOCTL_GET_STATS   SA_CTL(0x804, SA_ACCESS_ANY)   /* SA_STATS out */
#define SA_IOCTL_SET_POLICY  SA_CTL(0x805, SA_ACCESS_WRITE) /* SA_POLICY in */
#define SA_IOCTL_HELLO       SA_CTL(0x806, SA_ACCESS_WRITE) /* SA_HELLO in: registers agent PID */

#define SA_EVT_FILE_EXEC    1u /* execute-intent open of a regular file */
#define SA_EVT_FILE_WRITE   2u /* write to suspicious-extension / risky path */
#define SA_EVT_PROCESS      3u /* process created (ImageFileName in Path) */
#define SA_EVT_REGISTRY     4u /* write to a Run/RunOnce autostart key */

#define SA_ALLOW      1u
#define SA_BLOCK      2u
#define SA_QUARANTINE 3u /* kernel blocks; agent additionally quarantines the file */

#define SA_POL_FILE     0x01u /* minifilter callbacks enabled */
#define SA_POL_PROCESS  0x02u /* process notify enabled */
#define SA_POL_REGISTRY 0x04u /* registry callback enabled */
#define SA_POL_OB       0x08u /* handle stripping enabled */
#define SA_POL_WFP      0x10u /* WFP IP filters applied */
#define SA_POL_ALL      0x1fu

#define SA_MAX_IPS 2048u

typedef struct _SA_EVENT {
    UINT32 Id;     /* correlates with SA_VERDICT.Id */
    UINT32 Type;   /* SA_EVT_* */
    UINT32 Pid;    /* requesting / created process id */
    UINT32 ParentPid;
    UINT32 Flags;  /* bit0: execute intent, bit1: write intent */
    WCHAR  Path[512];
    WCHAR  Extra[256]; /* registry value name / command line / aux info */
} SA_EVENT;

typedef struct _SA_VERDICT {
    UINT32 Id;
    UINT32 Action; /* SA_ALLOW / SA_BLOCK / SA_QUARANTINE */
} SA_VERDICT;

typedef struct _SA_STATS {
    UINT64 Events;
    UINT64 Allowed;
    UINT64 Blocked;
    UINT64 Timeouts;
    UINT64 Dropped;
    UINT32 AgentConnected; /* 1 while agent holds the device open */
    UINT32 WfpFilters;     /* filters currently installed */
    UINT32 PolicyFlags;
    UINT32 TimeoutMs;
} SA_STATS;

typedef struct _SA_POLICY {
    UINT32 Flags;     /* SA_POL_* mask */
    UINT32 TimeoutMs; /* verdict wait timeout for blocking callbacks */
} SA_POLICY;

typedef struct _SA_HELLO {
    UINT32 Pid; /* agent process id (exempt from Ob stripping / file events) */
} SA_HELLO;

typedef SA_EVENT *PSA_EVENT;
typedef SA_VERDICT *PSA_VERDICT;
typedef SA_STATS *PSA_STATS;
typedef SA_POLICY *PSA_POLICY;
typedef SA_HELLO *PSA_HELLO;
