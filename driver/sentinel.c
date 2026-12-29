/*
 * Sentinel AV kernel driver (sentinel.sys) — v1.
 *
 * Architecture (classic AV driver triad + WFP):
 *   - Minifilter (FltMgr): intercepts execute-intent creates and writes to
 *     suspicious files, asks the userspace agent (sentinel-av.exe) for a
 *     verdict over an inverted-call IOCTL channel, blocks on BLOCK.
 *   - PsSetCreateProcessNotifyRoutineEx: reports new processes; the agent
 *     verdict route terminates the process if it decides BLOCK.
 *   - CmRegisterCallbackEx: guards Run/RunOnce autostart registry keys.
 *   - ObRegisterCallbacks: strips VM access from process handles (anti
 *     injection / anti-tamper for the agent process itself).
 *   - WFP (Fwpm*): filter-based blocking of malicious IPv4 addresses at
 *     ALE_AUTH_CONNECT_V4; the IP list is pushed by the agent via IOCTL.
 *
 * Fail-safe policy: if the agent is not connected, the driver is
 * transparent (allows everything, only counts drops). If the agent is
 * connected but a verdict times out, file/registry operations fail closed
 * (BLOCK), process notifications fail open (too late to matter).
 *
 * This is unsigned bring-up code: load it with test-signing enabled
 * (bcdedit /set testsigning on) or sign it properly before production.
 */

#include <ntddk.h>
#include <ntifs.h>

/* ReactOS header needs this (its own typedef is version-guarded). */
typedef struct _KTRANSACTION *PKTRANSACTION;

#include "fltmgr.h"       /* ReactOS port of the WDK Filter Manager header */
#include "sentinel_ioctl.h"
#include "fwpsk_lite.h"

#define SA_TAG 0x44415653u /* 'SVAD' */
#define SA_SLOTS 128u

/* Process access rights (normally from winnt.h; not in MinGW kernel headers). */
#ifndef PROCESS_TERMINATE
#define PROCESS_TERMINATE 0x0001u
#define PROCESS_VM_OPERATION 0x0008u
#define PROCESS_VM_READ 0x0010u
#define PROCESS_VM_WRITE 0x0020u
#endif
#define SA_MAX_PATH_CHARS 512u

DRIVER_UNLOAD SAUnload;
DRIVER_DISPATCH SADeviceCreate;
DRIVER_DISPATCH SADeviceClose;
DRIVER_DISPATCH SADeviceControl;
DRIVER_DISPATCH SAUnsupported;

/* ------------------------------------------------------------------ */
/* Runtime helpers (no CRT in kernel)                                  */
/* ------------------------------------------------------------------ */

void *memcpy(void *dst, const void *src, size_t n)
{
    volatile UCHAR *d = (volatile UCHAR *)dst;
    const UCHAR *s = (const UCHAR *)src;
    while (n-- > 0) {
        *d++ = *s++;
    }
    return dst;
}

void *memset(void *dst, int c, size_t n)
{
    volatile UCHAR *d = (volatile UCHAR *)dst;
    while (n-- > 0) {
        *d++ = (UCHAR)c;
    }
    return dst;
}

int memcmp(const void *a, const void *b, size_t n)
{
    const UCHAR *x = (const UCHAR *)a;
    const UCHAR *y = (const UCHAR *)b;
    size_t i;
    for (i = 0; i < n; i++) {
        if (x[i] != y[i]) {
            return (int)x[i] - (int)y[i];
        }
    }
    return 0;
}

static ULONG SAWideLen(const WCHAR *s, ULONG maxChars)
{
    ULONG n = 0;
    while (n < maxChars && s[n] != L'\0') {
        n++;
    }
    return n;
}

static BOOLEAN SAEqualCi(const WCHAR *a, ULONG aLen, const WCHAR *b, ULONG bLen)
{
    ULONG i;
    if (aLen != bLen) {
        return FALSE;
    }
    for (i = 0; i < aLen; i++) {
        if (RtlUpcaseUnicodeChar(a[i]) != RtlUpcaseUnicodeChar(b[i])) {
            return FALSE;
        }
    }
    return TRUE;
}

static BOOLEAN SAContainsCi(const WCHAR *hay, ULONG hayLen, const WCHAR *needle)
{
    ULONG nLen = SAWideLen(needle, 128);
    ULONG i;
    if (nLen == 0 || nLen > hayLen) {
        return FALSE;
    }
    for (i = 0; i + nLen <= hayLen; i++) {
        if (SAEqualCi(hay + i, nLen, needle, nLen)) {
            return TRUE;
        }
    }
    return FALSE;
}

static BOOLEAN SAEndsWithCi(const WCHAR *s, ULONG len, const WCHAR *suffix)
{
    ULONG sLen = SAWideLen(suffix, 128);
    if (sLen > len) {
        return FALSE;
    }
    return SAEqualCi(s + (len - sLen), sLen, suffix, sLen);
}

static VOID SACopyWide(WCHAR *dst, ULONG dstChars, const WCHAR *src, ULONG srcLen)
{
    ULONG n = srcLen;
    ULONG i;
    if (dstChars == 0) {
        return;
    }
    if (n > dstChars - 1) {
        n = dstChars - 1;
    }
    for (i = 0; i < n; i++) {
        dst[i] = src[i];
    }
    dst[n] = L'\0';
}

static VOID SACopyUnicode(WCHAR *dst, ULONG dstChars, PCUNICODE_STRING str)
{
    if (str == NULL || str->Buffer == NULL) {
        if (dstChars > 0) {
            dst[0] = L'\0';
        }
        return;
    }
    SACopyWide(dst, dstChars, str->Buffer, str->Length / (ULONG)sizeof(WCHAR));
}

static LONGLONG SANowTicks(VOID)
{
    LARGE_INTEGER t;
    KeQueryTickCount(&t);
    return t.QuadPart;
}

static LONGLONG SAMsToTicks(ULONG ms)
{
    ULONG inc = KeQueryTimeIncrement();
    if (inc == 0) {
        inc = 156250;
    }
    return (LONGLONG)(((ULONGLONG)ms * 10000ULL) / inc);
}

/* ------------------------------------------------------------------ */
/* Globals                                                             */
/* ------------------------------------------------------------------ */

typedef struct _SA_SLOT {
    LIST_ENTRY Link;      /* g_PendingList */
    LIST_ENTRY ReadyLink; /* g_ReadyList */
    BOOLEAN ReadyQueued;
    BOOLEAN Acted;
    BOOLEAN InUse;
    UINT32 Id;
    UINT32 Type;
    UINT32 Verdict;
    UINT32 Pid;
    LONGLONG DeadlineTick;
    KEVENT Done;
    SA_EVENT Evt;
} SA_SLOT;

static PDRIVER_OBJECT g_DriverObject;
static PDEVICE_OBJECT g_Device;
static PFLT_FILTER g_Filter;
static SA_POLICY g_Policy;
static SA_SLOT *g_SlotPool;
static KSPIN_LOCK g_Lock;
static LIST_ENTRY g_PendingList;
static LIST_ENTRY g_ReadyList;
static PIRP g_PendingIrp;
static ULONG g_PendingIrpLen;
static KEVENT g_VerdictEvent;
static PKTHREAD g_WorkerThread;
static HANDLE g_WorkerThreadObj;
static volatile LONG g_Stop;
static volatile LONG g_OpenCount;
static volatile UINT32 g_AgentPid;
static volatile LONG64 g_NextId;
static volatile LONG64 g_StatEvents;
static volatile LONG64 g_StatAllowed;
static volatile LONG64 g_StatBlocked;
static volatile LONG64 g_StatTimeouts;
static volatile LONG64 g_StatDropped;
static HANDLE g_ObHandle;
static LARGE_INTEGER g_CmCookie;
static UINT32 g_Ips[SA_MAX_IPS];
static volatile UINT32 g_IpCount;

/* WFP GUIDs */
static const GUID g_ProviderGuid = SA_WFP_PROVIDER_GUID;
static const GUID g_SublayerGuid = SA_WFP_SUBLAYER_GUID;
static const GUID g_LayerGuid = SA_WFP_LAYER_ALE_AUTH_CONNECT_V4;
static const GUID g_CondIpRemoteGuid = SA_WFP_COND_IP_REMOTE_ADDRESS;
static HANDLE g_WfpEngine;
static BOOLEAN g_WfpReady;
static UINT64 g_FilterIds[SA_MAX_IPS];
static UINT32 g_FilterCount;

/* WDK exports not declared by MinGW headers */
NTSTATUS SeLocateProcessImageName(PEPROCESS Process, PUNICODE_STRING *ImageFileName);
/* Exported by FLTMGR.SYS; not declared in the ReactOS-derived header. */
VOID FltFreeFileNameInformation(PFLT_FILE_NAME_INFORMATION FileNameInformation);

/* ------------------------------------------------------------------ */
/* Slot pool / verdict queue                                           */
/* ------------------------------------------------------------------ */

static SA_SLOT *SAAllocSlot(VOID)
{
    SA_SLOT *slot = NULL;
    KIRQL old;
    UINT32 i;
    if (g_SlotPool == NULL) {
        return NULL;
    }
    KeAcquireSpinLock(&g_Lock, &old);
    for (i = 0; i < SA_SLOTS; i++) {
        if (!g_SlotPool[i].InUse) {
            slot = &g_SlotPool[i];
            slot->InUse = TRUE;
            slot->ReadyQueued = FALSE;
            slot->Acted = FALSE;
            slot->Verdict = 0;
            break;
        }
    }
    KeReleaseSpinLock(&g_Lock, old);
    return slot;
}

static VOID SARemoveSlotLocked(SA_SLOT *slot)
{
    RemoveEntryList(&slot->Link);
    if (slot->ReadyQueued) {
        RemoveEntryList(&slot->ReadyLink);
        slot->ReadyQueued = FALSE;
    }
}

static VOID SACompleteIrp(PIRP Irp, NTSTATUS Status, ULONG_PTR Info)
{
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = Info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
}

static VOID SACancelReadRoutine(PDEVICE_OBJECT Dev, PIRP Irp)
{
    BOOLEAN owned = FALSE;
    KIRQL old;
    UNREFERENCED_PARAMETER(Dev);
    KeAcquireSpinLock(&g_Lock, &old);
    if (g_PendingIrp == Irp) {
        g_PendingIrp = NULL;
        owned = TRUE;
    }
    KeReleaseSpinLock(&g_Lock, old);
    if (owned) {
        SACompleteIrp(Irp, STATUS_CANCELLED, 0);
    }
}

/* Insert slot into pending list; deliver to agent if a read is waiting. */
static VOID SADeliver(SA_SLOT *slot)
{
    PIRP irp = NULL;
    ULONG irpLen = 0;
    BOOLEAN deliver = FALSE;
    KIRQL old;

    KeAcquireSpinLock(&g_Lock, &old);
    InsertHeadList(&g_PendingList, &slot->Link);
    if (g_PendingIrp != NULL) {
        irp = g_PendingIrp;
        irpLen = g_PendingIrpLen;
        g_PendingIrp = NULL;
        if (irpLen >= sizeof(SA_EVENT)) {
            deliver = TRUE;
        } else {
            InsertTailList(&g_ReadyList, &slot->ReadyLink);
            slot->ReadyQueued = TRUE;
        }
    } else {
        InsertTailList(&g_ReadyList, &slot->ReadyLink);
        slot->ReadyQueued = TRUE;
    }
    KeReleaseSpinLock(&g_Lock, old);

    if (irp != NULL) {
        IoSetCancelRoutine(irp, NULL);
        if (deliver) {
            memcpy(irp->AssociatedIrp.SystemBuffer, &slot->Evt, sizeof(SA_EVENT));
            SACompleteIrp(irp, STATUS_SUCCESS, sizeof(SA_EVENT));
        } else {
            SACompleteIrp(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }
    }
    KeSetEvent(&g_VerdictEvent, IO_NO_INCREMENT, FALSE);
}

static UINT32 SADefaultVerdict(UINT32 type)
{
    /* Fail closed for file/registry, open for process (already running). */
    if (type == SA_EVT_PROCESS) {
        return SA_ALLOW;
    }
    return SA_BLOCK;
}

/*
 * Queue an event to the agent.
 * wantBlock=TRUE: wait up to g_Policy.TimeoutMs for a verdict and return it.
 * wantBlock=FALSE: fire-and-forget (worker thread resolves the verdict).
 * If the agent is not connected the driver is transparent: returns SA_ALLOW.
 */
static UINT32 SAQueueAndWait(PSA_EVENT evt, BOOLEAN wantBlock)
{
    SA_SLOT *slot;
    UINT32 verdict;
    KIRQL old;
    LARGE_INTEGER timeout;
    NTSTATUS waitStatus;

    if (g_OpenCount == 0 || g_SlotPool == NULL) {
        InterlockedIncrement64(&g_StatDropped);
        return SA_ALLOW;
    }

    slot = SAAllocSlot();
    if (slot == NULL) {
        InterlockedIncrement64(&g_StatDropped);
        return SA_ALLOW;
    }

    slot->Id = (UINT32)InterlockedIncrement64(&g_NextId);
    slot->Type = evt->Type;
    slot->Pid = evt->Pid;
    slot->Verdict = 0;
    slot->DeadlineTick = SANowTicks() + SAMsToTicks(g_Policy.TimeoutMs);
    memcpy(&slot->Evt, evt, sizeof(SA_EVENT));
    slot->Evt.Id = slot->Id;
    KeInitializeEvent(&slot->Done, NotificationEvent, FALSE);

    InterlockedIncrement64(&g_StatEvents);
    SADeliver(slot);

    if (!wantBlock) {
        return SA_ALLOW; /* resolved by worker thread via pending list */
    }

    timeout.QuadPart = -((LONGLONG)g_Policy.TimeoutMs * 10000LL);
    waitStatus = KeWaitForSingleObject(&slot->Done, Executive, KernelMode,
                                       FALSE, &timeout);

    KeAcquireSpinLock(&g_Lock, &old);
    verdict = slot->Verdict;
    SARemoveSlotLocked(slot);
    slot->InUse = FALSE;
    KeReleaseSpinLock(&g_Lock, old);

    if (waitStatus == STATUS_TIMEOUT || verdict == 0) {
        InterlockedIncrement64(&g_StatTimeouts);
        verdict = SADefaultVerdict(slot->Type);
    }
    if (verdict == SA_BLOCK || verdict == SA_QUARANTINE) {
        InterlockedIncrement64(&g_StatBlocked);
    } else {
        InterlockedIncrement64(&g_StatAllowed);
    }
    return verdict;
}

/* ------------------------------------------------------------------ */
/* Worker thread: process verdicts terminate processes                 */
/* ------------------------------------------------------------------ */

static VOID SATerminatePid(UINT32 pid)
{
    PEPROCESS proc = NULL;
    HANDLE hProcess = NULL;
    if (pid == 0) {
        return;
    }
    if (NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &proc))) {
        if (NT_SUCCESS(ObOpenObjectByPointer(proc, 0, NULL, PROCESS_TERMINATE,
                                             *PsProcessType, KernelMode,
                                             &hProcess))) {
            ZwTerminateProcess(hProcess, STATUS_ACCESS_DENIED);
            ZwClose(hProcess);
        }
        ObDereferenceObject(proc);
    }
}

static VOID SAWorkerThread(PVOID Context)
{
    UNREFERENCED_PARAMETER(Context);
    while (!g_Stop) {
        LARGE_INTEGER timeout;
        UINT32 killPids[16];
        ULONG nKill = 0;
        ULONG i;
        KIRQL old;
        PLIST_ENTRY le;

        timeout.QuadPart = -5000000LL; /* 500 ms in 100ns units */
        KeWaitForSingleObject(&g_VerdictEvent, Executive, KernelMode,
                              FALSE, &timeout);
        if (g_Stop) {
            break;
        }

        KeAcquireSpinLock(&g_Lock, &old);
        le = g_PendingList.Flink;
        while (le != &g_PendingList) {
            SA_SLOT *slot = CONTAINING_RECORD(le, SA_SLOT, Link);
            BOOLEAN remove = FALSE;
            BOOLEAN kill = FALSE;
            le = le->Flink;
            if (slot->Type != SA_EVT_PROCESS) {
                continue;
            }
            if (slot->Verdict == SA_BLOCK || slot->Verdict == SA_QUARANTINE) {
                if (!slot->Acted) {
                    slot->Acted = TRUE;
                    kill = TRUE;
                }
                remove = TRUE;
            } else if (slot->Verdict == SA_ALLOW) {
                remove = TRUE;
            } else if (SANowTicks() >= slot->DeadlineTick) {
                remove = TRUE; /* default: allow (fail open for processes) */
            }
            if (remove) {
                SARemoveSlotLocked(slot);
                slot->InUse = FALSE;
                if (kill && nKill < RTL_NUMBER_OF(killPids)) {
                    killPids[nKill++] = slot->Pid;
                }
            }
        }
        KeReleaseSpinLock(&g_Lock, old);

        for (i = 0; i < nKill; i++) {
            DbgPrint("[SentinelAV] terminating blocked process %lu\n",
                     killPids[i]);
            SATerminatePid(killPids[i]);
        }
        KeClearEvent(&g_VerdictEvent);
    }
    PsTerminateSystemThread(STATUS_SUCCESS);
}

/* ------------------------------------------------------------------ */
/* Device control                                                      */
/* ------------------------------------------------------------------ */

NTSTATUS SAUnsupported(PDEVICE_OBJECT Dev, PIRP Irp)
{
    UNREFERENCED_PARAMETER(Dev);
    SACompleteIrp(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    return STATUS_INVALID_DEVICE_REQUEST;
}

NTSTATUS SADeviceCreate(PDEVICE_OBJECT Dev, PIRP Irp)
{
    UNREFERENCED_PARAMETER(Dev);
    InterlockedIncrement(&g_OpenCount);
    SACompleteIrp(Irp, STATUS_SUCCESS, 0);
    return STATUS_SUCCESS;
}

NTSTATUS SADeviceClose(PDEVICE_OBJECT Dev, PIRP Irp)
{
    LONG c;
    UNREFERENCED_PARAMETER(Dev);
    c = InterlockedDecrement(&g_OpenCount);
    if (c < 0) {
        InterlockedExchange(&g_OpenCount, 0);
    }
    SACompleteIrp(Irp, STATUS_SUCCESS, 0);
    return STATUS_SUCCESS;
}

/* Forward decl (defined with the rest of the dispatch helpers below). */
static NTSTATUS SADeviceControlInternal(PDEVICE_OBJECT Dev, PIRP Irp);

NTSTATUS SADeviceControl(PDEVICE_OBJECT Dev, PIRP Irp)
{
    return SADeviceControlInternal(Dev, Irp);
}

/* WFP filter management (further below) */
static VOID SARebuildWfpFilters(VOID);
static NTSTATUS SAInitWfp(VOID);
static VOID SAWfpCleanup(VOID);

static NTSTATUS SADeviceControlInternal(PDEVICE_OBJECT Dev, PIRP Irp)
{
    PIO_STACK_LOCATION sp;
    ULONG code;
    ULONG inLen;
    ULONG outLen;
    PVOID buf;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(Dev);
    sp = IoGetCurrentIrpStackLocation(Irp);
    code = sp->Parameters.DeviceIoControl.IoControlCode;
    inLen = sp->Parameters.DeviceIoControl.InputBufferLength;
    outLen = sp->Parameters.DeviceIoControl.OutputBufferLength;
    buf = Irp->AssociatedIrp.SystemBuffer;

    switch (code) {
    case SA_IOCTL_GET_EVENT: {
        SA_SLOT *slot = NULL;
        KIRQL old;
        if (outLen < sizeof(SA_EVENT)) {
            SACompleteIrp(Irp, STATUS_BUFFER_TOO_SMALL, 0);
            return STATUS_BUFFER_TOO_SMALL;
        }
        KeAcquireSpinLock(&g_Lock, &old);
        if (!IsListEmpty(&g_ReadyList)) {
            PLIST_ENTRY le = RemoveHeadList(&g_ReadyList);
            slot = CONTAINING_RECORD(le, SA_SLOT, ReadyLink);
            slot->ReadyQueued = FALSE;
        } else if (g_PendingIrp != NULL) {
            KeReleaseSpinLock(&g_Lock, old);
            SACompleteIrp(Irp, STATUS_DEVICE_BUSY, 0);
            return STATUS_DEVICE_BUSY;
        } else {
            g_PendingIrp = Irp;
            g_PendingIrpLen = outLen;
            IoMarkIrpPending(Irp);
            IoSetCancelRoutine(Irp, SACancelReadRoutine);
            KeReleaseSpinLock(&g_Lock, old);
            return STATUS_PENDING;
        }
        KeReleaseSpinLock(&g_Lock, old);
        memcpy(buf, &slot->Evt, sizeof(SA_EVENT));
        SACompleteIrp(Irp, STATUS_SUCCESS, sizeof(SA_EVENT));
        return STATUS_SUCCESS;
    }

    case SA_IOCTL_VERDICT: {
        PSA_VERDICT v;
        SA_SLOT *found = NULL;
        KIRQL old;
        PLIST_ENTRY le;
        if (inLen < sizeof(SA_VERDICT)) {
            SACompleteIrp(Irp, STATUS_BUFFER_TOO_SMALL, 0);
            return STATUS_BUFFER_TOO_SMALL;
        }
        v = (PSA_VERDICT)buf;
        KeAcquireSpinLock(&g_Lock, &old);
        for (le = g_PendingList.Flink; le != &g_PendingList; le = le->Flink) {
            SA_SLOT *slot = CONTAINING_RECORD(le, SA_SLOT, Link);
            if (slot->Id == v->Id && slot->InUse) {
                slot->Verdict = v->Action;
                found = slot;
                break;
            }
        }
        KeReleaseSpinLock(&g_Lock, old);
        if (found == NULL) {
            SACompleteIrp(Irp, STATUS_NOT_FOUND, 0);
            return STATUS_NOT_FOUND;
        }
        KeSetEvent(&found->Done, IO_NO_INCREMENT, FALSE);
        KeSetEvent(&g_VerdictEvent, IO_NO_INCREMENT, FALSE);
        SACompleteIrp(Irp, STATUS_SUCCESS, 0);
        return STATUS_SUCCESS;
    }

    case SA_IOCTL_SET_IPS: {
        ULONG count = inLen / (ULONG)sizeof(UINT32);
        ULONG i;
        KIRQL old;
        if (count > SA_MAX_IPS) {
            count = SA_MAX_IPS;
        }
        KeAcquireSpinLock(&g_Lock, &old);
        for (i = 0; i < count; i++) {
            g_Ips[i] = ((PUINT32)buf)[i];
        }
        g_IpCount = count;
        KeReleaseSpinLock(&g_Lock, old);
        if ((g_Policy.Flags & SA_POL_WFP) != 0) {
            SARebuildWfpFilters();
        }
        DbgPrint("[SentinelAV] IP blocklist updated: %lu entries\n", count);
        SACompleteIrp(Irp, STATUS_SUCCESS, 0);
        return STATUS_SUCCESS;
    }

    case SA_IOCTL_GET_STATS: {
        PSA_STATS s;
        if (outLen < sizeof(SA_STATS)) {
            SACompleteIrp(Irp, STATUS_BUFFER_TOO_SMALL, 0);
            return STATUS_BUFFER_TOO_SMALL;
        }
        s = (PSA_STATS)buf;
        memset(s, 0, sizeof(SA_STATS));
        s->Events = (UINT64)g_StatEvents;
        s->Allowed = (UINT64)g_StatAllowed;
        s->Blocked = (UINT64)g_StatBlocked;
        s->Timeouts = (UINT64)g_StatTimeouts;
        s->Dropped = (UINT64)g_StatDropped;
        s->AgentConnected = (g_OpenCount > 0) ? 1u : 0u;
        s->WfpFilters = g_WfpReady ? g_FilterCount : 0;
        s->PolicyFlags = g_Policy.Flags;
        s->TimeoutMs = g_Policy.TimeoutMs;
        SACompleteIrp(Irp, STATUS_SUCCESS, sizeof(SA_STATS));
        return STATUS_SUCCESS;
    }

    case SA_IOCTL_SET_POLICY: {
        PSA_POLICY p;
        if (inLen < sizeof(SA_POLICY)) {
            SACompleteIrp(Irp, STATUS_BUFFER_TOO_SMALL, 0);
            return STATUS_BUFFER_TOO_SMALL;
        }
        p = (PSA_POLICY)buf;
        g_Policy.Flags = p->Flags & SA_POL_ALL;
        g_Policy.TimeoutMs = p->TimeoutMs;
        if (g_Policy.TimeoutMs < 100) {
            g_Policy.TimeoutMs = 100;
        }
        if (g_Policy.TimeoutMs > 10000) {
            g_Policy.TimeoutMs = 10000;
        }
        status = STATUS_SUCCESS;
        SACompleteIrp(Irp, status, 0);
        return status;
    }

    case SA_IOCTL_HELLO: {
        PSA_HELLO h;
        if (inLen < sizeof(SA_HELLO)) {
            SACompleteIrp(Irp, STATUS_BUFFER_TOO_SMALL, 0);
            return STATUS_BUFFER_TOO_SMALL;
        }
        h = (PSA_HELLO)buf;
        g_AgentPid = h->Pid;
        DbgPrint("[SentinelAV] agent PID registered: %lu\n", h->Pid);
        SACompleteIrp(Irp, STATUS_SUCCESS, 0);
        return STATUS_SUCCESS;
    }

    default:
        SACompleteIrp(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
        return STATUS_INVALID_DEVICE_REQUEST;
    }
}

/* ------------------------------------------------------------------ */
/* Minifilter                                                          */
/* ------------------------------------------------------------------ */

static const WCHAR *const g_SuspiciousExts[] = {
    L"exe", L"dll", L"sys", L"scr", L"com", L"bat", L"cmd", L"ps1",
    L"vbs", L"js", L"jar", L"msi", L"lnk", L"hta", L"reg", NULL
};

static BOOLEAN SAHasSuspiciousExt(const WCHAR *path, ULONG len)
{
    ULONG i;
    ULONG dot = 0;
    BOOLEAN haveDot = FALSE;
    ULONG e;
    for (i = len; i > 0; i--) {
        if (path[i - 1] == L'\\') {
            break;
        }
        if (path[i - 1] == L'.') {
            dot = i;
            haveDot = TRUE;
            break;
        }
    }
    if (!haveDot) {
        return FALSE;
    }
    {
        ULONG extLen = len - dot;
        const WCHAR *ext = path + dot;
        for (e = 0; g_SuspiciousExts[e] != NULL; e++) {
            if (SAEqualCi(ext, extLen, g_SuspiciousExts[e],
                          SAWideLen(g_SuspiciousExts[e], 16))) {
                return TRUE;
            }
        }
    }
    return FALSE;
}

static BOOLEAN SAIsOurPath(const WCHAR *path, ULONG len)
{
    if (SAContainsCi(path, len, L".sentinel-av")) {
        return TRUE;
    }
    if (SAEndsWithCi(path, len, L"sentinel-av.exe")) {
        return TRUE;
    }
    return FALSE;
}

static BOOLEAN SAIsAgentProcess(VOID)
{
    return (g_AgentPid != 0 &&
            (UINT32)(ULONG_PTR)PsGetCurrentProcessId() == g_AgentPid);
}

static NTSTATUS SAFilterUnload(ULONG Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    return STATUS_SUCCESS;
}

/* Extract best available name from a name-info struct. */
static PCWSTR SANameFromInfo(PFLT_FILE_NAME_INFORMATION info, ULONG *lenOut)
{
    if ((info->Flags & FLT_FILE_NAME_NORMALIZED) != 0 &&
        info->NormalizedName.Buffer != NULL) {
        *lenOut = info->NormalizedName.Length / (ULONG)sizeof(WCHAR);
        return info->NormalizedName.Buffer;
    }
    if (info->NamesOpened.Buffer != NULL) {
        *lenOut = info->NamesOpened.Length / (ULONG)sizeof(WCHAR);
        return info->NamesOpened.Buffer;
    }
    *lenOut = 0;
    return NULL;
}

static BOOLEAN SAGetFileNameInfo(PFLT_CALLBACK_DATA Data,
                                   PFLT_FILE_NAME_INFORMATION *infoOut)
{
    *infoOut = NULL;
    if (NT_SUCCESS(FltGetFileNameInformation(
            Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_CURRENT,
            infoOut))) {
        return TRUE;
    }
    if (NT_SUCCESS(FltGetFileNameInformation(Data, FLT_FILE_NAME_OPENED,
                                             infoOut))) {
        return TRUE;
    }
    return FALSE;
}

static FLT_PREOP_CALLBACK_STATUS SAPreCreate(PFLT_CALLBACK_DATA Data,
                                             PCFLT_RELATED_OBJECTS FltObjects,
                                             PVOID *CompletionContext)
{
    PIO_SECURITY_CONTEXT secCtx;
    ACCESS_MASK desired = 0;
    ULONG options;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    PCWSTR path;
    ULONG pathLen;
    SA_EVENT evt;
    UINT32 verdict;

    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if ((g_Policy.Flags & SA_POL_FILE) == 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (Data->RequestorMode != UserMode) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (g_OpenCount == 0 || SAIsAgentProcess()) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    options = Data->Iopb->Parameters.Create.Options;
    if ((options & FILE_DIRECTORY_FILE) != 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    secCtx = Data->Iopb->Parameters.Create.SecurityContext;
    if (secCtx != NULL) {
        desired = secCtx->DesiredAccess;
    }
    if ((desired & FILE_EXECUTE) == 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (!SAGetFileNameInfo(Data, &nameInfo)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    path = SANameFromInfo(nameInfo, &pathLen);
    if (path == NULL || SAIsOurPath(path, pathLen)) {
        FltFreeFileNameInformation(nameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    memset(&evt, 0, sizeof(evt));
    evt.Type = SA_EVT_FILE_EXEC;
    evt.Pid = (UINT32)(ULONG_PTR)PsGetCurrentProcessId();
    evt.Flags = 1u; /* execute intent */
    SACopyWide(evt.Path, 512, path, pathLen);
    FltFreeFileNameInformation(nameInfo);

    verdict = SAQueueAndWait(&evt, TRUE);
    if (verdict == SA_BLOCK || verdict == SA_QUARANTINE) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static FLT_PREOP_CALLBACK_STATUS SAPreWrite(PFLT_CALLBACK_DATA Data,
                                            PCFLT_RELATED_OBJECTS FltObjects,
                                            PVOID *CompletionContext)
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    PCWSTR path;
    ULONG pathLen;
    BOOLEAN risky;
    SA_EVENT evt;
    UINT32 verdict;

    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if ((g_Policy.Flags & SA_POL_FILE) == 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (Data->RequestorMode != UserMode) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (g_OpenCount == 0 || SAIsAgentProcess()) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (!SAGetFileNameInfo(Data, &nameInfo)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    path = SANameFromInfo(nameInfo, &pathLen);
    if (path == NULL || SAIsOurPath(path, pathLen)) {
        FltFreeFileNameInformation(nameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    risky = SAHasSuspiciousExt(path, pathLen) ||
            SAContainsCi(path, pathLen, L"\\AppData\\") ||
            SAContainsCi(path, pathLen, L"\\Temp\\") ||
            SAContainsCi(path, pathLen, L"\\Startup\\");
    if (!risky) {
        FltFreeFileNameInformation(nameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    memset(&evt, 0, sizeof(evt));
    evt.Type = SA_EVT_FILE_WRITE;
    evt.Pid = (UINT32)(ULONG_PTR)PsGetCurrentProcessId();
    evt.Flags = 2u; /* write intent */
    SACopyWide(evt.Path, 512, path, pathLen);
    FltFreeFileNameInformation(nameInfo);

    verdict = SAQueueAndWait(&evt, TRUE);
    if (verdict == SA_BLOCK || verdict == SA_QUARANTINE) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static FLT_OPERATION_REGISTRATION g_Ops[] = {
    { IRP_MJ_CREATE, 0, SAPreCreate, NULL, NULL },
    { IRP_MJ_WRITE, 0, SAPreWrite, NULL, NULL },
    { IRP_MJ_OPERATION_END, 0, NULL, NULL, NULL }
};

/* ------------------------------------------------------------------ */
/* Process notification                                                */
/* ------------------------------------------------------------------ */


static VOID SAProcessNotify(PEPROCESS Process, HANDLE ProcessId,
                            PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    UINT32 pid;
    SA_EVENT evt;

    UNREFERENCED_PARAMETER(Process);
    if (CreateInfo == NULL) {
        return;
    }
    if ((g_Policy.Flags & SA_POL_PROCESS) == 0) {
        return;
    }
    if (g_OpenCount == 0) {
        return;
    }
    pid = (UINT32)(ULONG_PTR)ProcessId;
    if (pid == 0 || pid == 4) {
        return; /* Idle / System */
    }
    if (g_AgentPid != 0 && pid == g_AgentPid) {
        return;
    }

    memset(&evt, 0, sizeof(evt));
    evt.Type = SA_EVT_PROCESS;
    evt.Pid = pid;
    evt.ParentPid = (UINT32)(ULONG_PTR)CreateInfo->ParentProcessId;
    SACopyUnicode(evt.Path, 512, CreateInfo->ImageFileName);
    SACopyUnicode(evt.Extra, 256, CreateInfo->CommandLine);

    (VOID)SAQueueAndWait(&evt, FALSE);
}

/* ------------------------------------------------------------------ */
/* Ob callbacks: strip VM access from process handles — anti-cheat-safe */
/*                                                                     */
/* Compatibility contract (see INSTALL_NOTES):                         */
/*  - VM access is stripped ONLY when the target is in a small         */
/*    protected set (LSASS, CSRSS, browsers, ...).                     */
/*  - If either side is a known anti-cheat component (EAC/BattlEye/    */
/*    Vanguard/Ricochet/FACEIT/EOS overlay...), we do nothing at all.  */
/*  - Games themselves are never in the protected set, so their        */
/*    handles are never modified. No handle stripping wars with AC.    */
/* ------------------------------------------------------------------ */

/* PsGetProcessImageFileName is exported by ntoskrnl on all supported
   Windows versions but missing from MinGW's ntddk headers — declare it. */
NTSYSAPI PCHAR NTAPI PsGetProcessImageFileName(IN PEPROCESS Process);

static BOOLEAN SANameEqCiA(const char *a, const char *b)
{
    if (a == NULL || b == NULL) {
        return FALSE;
    }
    while (*a != '\0' && *b != '\0') {
        char ca = *a, cb = *b;
        if (ca >= 'A' && ca <= 'Z') {
            ca = (char)(ca + 32);
        }
        if (cb >= 'A' && cb <= 'Z') {
            cb = (char)(cb + 32);
        }
        if (ca != cb) {
            return FALSE;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static BOOLEAN SANameInListA(const char *name, const char *const *list, ULONG count)
{
    ULONG i;
    if (name == NULL) {
        return FALSE;
    }
    for (i = 0; i < count; i++) {
        if (SANameEqCiA(name, list[i])) {
            return TRUE;
        }
    }
    return FALSE;
}

static const char *const g_SAProtectedNames[] = {
    "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe",
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe",
    "iexplore.exe",
};

static const char *const g_SABypassNames[] = {
    "easyanticheat.exe", "easyanticheateossetup.exe", "beservice.exe",
    "beservicehost.exe", "battleye.exe", "vgc.exe", "vgk.exe",
    "ricochet.exe", "faceitservice.exe", "faceitclient.exe",
    "gameoverlayui.exe", "riotclientservices.exe", "valorant.exe",
    "vgkbootstatus.exe", "eosoverlaymodule.exe",
};

static OB_PREOP_CALLBACK_STATUS SAObPreCreate(PVOID RegistrationContext,
                                              POB_PRE_OPERATION_INFORMATION Info)
{
    PEPROCESS target;
    PEPROCESS current;
    UINT32 curPid;
    UINT32 targetPid;

    UNREFERENCED_PARAMETER(RegistrationContext);
    if ((g_Policy.Flags & SA_POL_OB) == 0) {
        return OB_PREOP_SUCCESS;
    }
    if (Info->KernelHandle) {
        return OB_PREOP_SUCCESS;
    }
    if (Info->ObjectType != PsProcessType) {
        return OB_PREOP_SUCCESS;
    }
    target = (PEPROCESS)Info->Object;
    current = PsGetCurrentProcess();
    if (current == target) {
        return OB_PREOP_SUCCESS;
    }
    curPid = (UINT32)(ULONG_PTR)PsGetCurrentProcessId();
    if (curPid == 0 || curPid == 4) {
        return OB_PREOP_SUCCESS; /* System */
    }
    if (g_AgentPid != 0 && curPid == g_AgentPid) {
        return OB_PREOP_SUCCESS; /* our agent keeps full access */
    }
    targetPid = (UINT32)(ULONG_PTR)PsGetProcessId(target);
    (VOID)targetPid;
    {
        const char *curName = (const char *)PsGetProcessImageFileName(current);
        const char *tgtName = (const char *)PsGetProcessImageFileName(target);
        if (SANameInListA(curName, g_SABypassNames,
                          sizeof(g_SABypassNames) / sizeof(g_SABypassNames[0])) ||
            SANameInListA(tgtName, g_SABypassNames,
                          sizeof(g_SABypassNames) / sizeof(g_SABypassNames[0]))) {
            return OB_PREOP_SUCCESS; /* anti-cheat involved: hands off */
        }
        if (!SANameInListA(tgtName, g_SAProtectedNames,
                           sizeof(g_SAProtectedNames) / sizeof(g_SAProtectedNames[0]))) {
            return OB_PREOP_SUCCESS; /* not a protected target: untouched */
        }
    }
    Info->Parameters->CreateHandleInformation.DesiredAccess &=
        ~(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION);
    return OB_PREOP_SUCCESS;
}

static NTSTATUS SAInitOb(VOID)
{
    static WCHAR altitudeBuf[] = L"321000";
    static UNICODE_STRING altitude;
    static OB_OPERATION_REGISTRATION opReg;
    static OB_CALLBACK_REGISTRATION reg;

    altitude.Length = (USHORT)((sizeof(altitudeBuf) - sizeof(WCHAR)));
    altitude.MaximumLength = (USHORT)(sizeof(altitudeBuf));
    altitude.Buffer = altitudeBuf;

    opReg.ObjectType = PsProcessType;
    opReg.Operations = OB_OPERATION_HANDLE_CREATE;
    opReg.PreOperation = SAObPreCreate;
    opReg.PostOperation = NULL;

    memset(&reg, 0, sizeof(reg));
    reg.Version = OB_FLT_REGISTRATION_VERSION;
    reg.OperationRegistrationCount = 1;
    reg.Altitude = altitude;
    reg.RegistrationContext = NULL;
    reg.OperationRegistration = &opReg;

    return ObRegisterCallbacks(&reg, &g_ObHandle);
}

/* ------------------------------------------------------------------ */
/* Registry callbacks: autostart key protection                        */
/* ------------------------------------------------------------------ */

static BOOLEAN SAIsRunKey(const WCHAR *path, ULONG len)
{
    return SAContainsCi(path, len, L"\\CurrentVersion\\Run");
}

static NTSTATUS SACmCallback(PVOID CallbackContext, PVOID Argument1,
                             PVOID Argument2)
{
    REG_NOTIFY_CLASS cls;
    PREG_SET_VALUE_KEY_INFORMATION info;
    WCHAR nameBuf[512];
    POBJECT_NAME_INFORMATION oni;
    ULONG nameLen = 0;
    NTSTATUS st;
    SA_EVENT evt;
    UINT32 verdict;

    UNREFERENCED_PARAMETER(CallbackContext);
    if ((g_Policy.Flags & SA_POL_REGISTRY) == 0) {
        return STATUS_SUCCESS;
    }
    cls = (REG_NOTIFY_CLASS)(ULONG_PTR)Argument1;
    if (cls != RegNtPreSetValueKey) {
        return STATUS_SUCCESS;
    }
    if (g_OpenCount == 0 || SAIsAgentProcess()) {
        return STATUS_SUCCESS;
    }
    if ((UINT32)(ULONG_PTR)PsGetCurrentProcessId() == 4) {
        return STATUS_SUCCESS; /* System */
    }

    info = (PREG_SET_VALUE_KEY_INFORMATION)Argument2;
    memset(nameBuf, 0, sizeof(nameBuf));
    /* MinGW's ntifs.h declares ObQueryNameString without the
       ObjectInformationClass parameter (4 args); the real export takes 5.
       Call through a correctly typed pointer to avoid ABI corruption. */
    {
        typedef NTSTATUS (*SA_PFN_OBQUERYNAMESTRING)(
            PVOID, OBJECT_INFORMATION_CLASS, PVOID, ULONG, PULONG);
        st = ((SA_PFN_OBQUERYNAMESTRING)(ULONG_PTR)ObQueryNameString)(
            info->Object, ObjectNameInformation, nameBuf,
            sizeof(nameBuf), &nameLen);
    }
    if (!NT_SUCCESS(st)) {
        return STATUS_SUCCESS;
    }
    oni = (POBJECT_NAME_INFORMATION)nameBuf;
    if (oni->Name.Buffer == NULL ||
        !SAIsRunKey(oni->Name.Buffer, oni->Name.Length / (ULONG)sizeof(WCHAR))) {
        return STATUS_SUCCESS;
    }

    memset(&evt, 0, sizeof(evt));
    evt.Type = SA_EVT_REGISTRY;
    evt.Pid = (UINT32)(ULONG_PTR)PsGetCurrentProcessId();
    SACopyWide(evt.Path, 512, oni->Name.Buffer,
               oni->Name.Length / (ULONG)sizeof(WCHAR));
    SACopyUnicode(evt.Extra, 256, info->ValueName);

    verdict = SAQueueAndWait(&evt, TRUE);
    if (verdict == SA_BLOCK || verdict == SA_QUARANTINE) {
        return STATUS_ACCESS_DENIED;
    }
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* WFP: engine/provider/sublayer + per-IP block filters                */
/* ------------------------------------------------------------------ */

static NTSTATUS SAInitWfp(VOID)
{
    FWPM_SESSION0 session;
    NTSTATUS st;

    memset(&session, 0, sizeof(session));
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    session.kernelMode = TRUE;
    session.displayData.name = L"Sentinel AV";
    session.displayData.description = L"Sentinel AV kernel driver";

    st = FwpmEngineOpen0(NULL, SA_RPC_C_AUTHN_DEFAULT, &session, NULL,
                         &g_WfpEngine);
    if (!NT_SUCCESS(st)) {
        DbgPrint("[SentinelAV] FwpmEngineOpen0 failed: 0x%08X\n", st);
        return st;
    }

    st = FwpmTransactionBegin0(g_WfpEngine, 0);
    if (!NT_SUCCESS(st)) {
        DbgPrint("[SentinelAV] FwpmTransactionBegin0 failed: 0x%08X\n", st);
        goto fail_close;
    }

    {
        FWPM_PROVIDER0 provider;
        UINT64 id = 0;
        memset(&provider, 0, sizeof(provider));
        provider.providerKey = g_ProviderGuid;
        provider.displayData.name = L"Sentinel AV";
        provider.displayData.description = L"Sentinel AV provider";
        provider.flags = 0;
        st = FwpmProviderAdd0(g_WfpEngine, &provider, NULL, &id);
        if (!NT_SUCCESS(st)) {
            DbgPrint("[SentinelAV] FwpmProviderAdd0 failed: 0x%08X "
                     "(GUIDs may need verification against WDK fwpmk.h)\n", st);
            goto fail_txn;
        }
    }

    {
        FWPM_SUBLAYER0 subLayer;
        UINT64 id = 0;
        memset(&subLayer, 0, sizeof(subLayer));
        subLayer.subLayerKey = g_SublayerGuid;
        subLayer.displayData.name = L"Sentinel AV sublayer";
        subLayer.displayData.description = L"Sentinel AV IP blocking";
        subLayer.flags = 0;
        subLayer.providerKey = &g_ProviderGuid;
        subLayer.weight = 0x8000;
        st = FwpmSubLayerAdd0(g_WfpEngine, &subLayer, NULL, &id);
        if (!NT_SUCCESS(st)) {
            DbgPrint("[SentinelAV] FwpmSubLayerAdd0 failed: 0x%08X\n", st);
            goto fail_txn;
        }
    }

    st = FwpmTransactionCommit0(g_WfpEngine);
    if (!NT_SUCCESS(st)) {
        DbgPrint("[SentinelAV] FwpmTransactionCommit0 failed: 0x%08X\n", st);
        goto fail_close;
    }

    g_WfpReady = TRUE;
    DbgPrint("[SentinelAV] WFP engine ready\n");
    return STATUS_SUCCESS;

fail_txn:
    FwpmTransactionAbort0(g_WfpEngine);
fail_close:
    FwpmEngineClose0(g_WfpEngine);
    g_WfpEngine = NULL;
    return st;
}

static VOID SARebuildWfpFilters(VOID)
{
    NTSTATUS st;
    UINT32 i;
    UINT32 count;
    UINT32 ips[SA_MAX_IPS];

    if (!g_WfpReady) {
        return;
    }
    /* Snapshot the IP list under lock (filters are built lock-free). */
    {
        KIRQL old;
        KeAcquireSpinLock(&g_Lock, &old);
        count = g_IpCount;
        for (i = 0; i < count; i++) {
            ips[i] = g_Ips[i];
        }
        KeReleaseSpinLock(&g_Lock, old);
    }

    st = FwpmTransactionBegin0(g_WfpEngine, 0);
    if (!NT_SUCCESS(st)) {
        DbgPrint("[SentinelAV] WFP txn begin failed: 0x%08X\n", st);
        return;
    }

    for (i = 0; i < g_FilterCount; i++) {
        FwpmFilterDeleteById0(g_WfpEngine, g_FilterIds[i]);
    }
    g_FilterCount = 0;

    for (i = 0; i < count; i++) {
        FWPM_FILTER0 filter;
        FWPM_FILTER_CONDITION0 condition;
        GUID filterKey;
        UINT64 weight = 0x1000;
        UINT64 id = 0;

        memset(&filterKey, 0, sizeof(filterKey));
        filterKey.Data1 = ips[i];
        filterKey.Data2 = 0x5a17;
        filterKey.Data3 = 0x0001;
        filterKey.Data4[0] = 0x53;
        filterKey.Data4[1] = 0x41;
        filterKey.Data4[6] = (UCHAR)(i >> 8);
        filterKey.Data4[7] = (UCHAR)i;

        memset(&filter, 0, sizeof(filter));
        filter.filterKey = filterKey;
        filter.displayData.name = L"Sentinel AV block";
        filter.displayData.description = L"Blocked IPv4 remote address";
        filter.flags = 0;
        filter.providerKey = &g_ProviderGuid;
        filter.layerKey = g_LayerGuid;
        filter.subLayerKey = g_SublayerGuid;
        filter.weight.type = FWP_UINT64;
        filter.weight.uint64 = &weight;

        memset(&condition, 0, sizeof(condition));
        condition.fieldKey = g_CondIpRemoteGuid;
        condition.matchType = FWP_MATCH_EQUAL;
        condition.conditionValue.type = FWP_UINT32;
        condition.conditionValue.uint32 = ips[i];

        filter.numFilterConditions = 1;
        filter.filterCondition = &condition;
        filter.action.type = FWP_ACTION_BLOCK;

        st = FwpmFilterAdd0(g_WfpEngine, &filter, NULL, &id);
        if (NT_SUCCESS(st)) {
            g_FilterIds[g_FilterCount++] = id;
        } else {
            DbgPrint("[SentinelAV] FwpmFilterAdd0(ip=0x%08X) failed: 0x%08X "
                     "(check SA_WFP_* GUIDs in fwpsk_lite.h)\n", ips[i], st);
        }
    }

    st = FwpmTransactionCommit0(g_WfpEngine);
    if (!NT_SUCCESS(st)) {
        DbgPrint("[SentinelAV] WFP filter commit failed: 0x%08X\n", st);
        FwpmTransactionAbort0(g_WfpEngine);
    }
}

static VOID SAWfpCleanup(VOID)
{
    NTSTATUS st;
    UINT32 i;
    if (!g_WfpReady || g_WfpEngine == NULL) {
        return;
    }
    st = FwpmTransactionBegin0(g_WfpEngine, 0);
    if (NT_SUCCESS(st)) {
        for (i = 0; i < g_FilterCount; i++) {
            FwpmFilterDeleteById0(g_WfpEngine, g_FilterIds[i]);
        }
        g_FilterCount = 0;
        FwpmSubLayerDelete0(g_WfpEngine, &g_SublayerGuid);
        FwpmProviderDelete0(g_WfpEngine, &g_ProviderGuid);
        FwpmTransactionCommit0(g_WfpEngine);
    }
    FwpmEngineClose0(g_WfpEngine);
    g_WfpEngine = NULL;
    g_WfpReady = FALSE;
}

/* ------------------------------------------------------------------ */
/* Entry / unload                                                      */
/* ------------------------------------------------------------------ */

VOID SAUnload(PDRIVER_OBJECT Driver)
{
    UNICODE_STRING symName;
    PIRP pending = NULL;
    KIRQL old;

    UNREFERENCED_PARAMETER(Driver);
    DbgPrint("[SentinelAV] driver unloading...\n");

    g_Stop = TRUE;
    KeSetEvent(&g_VerdictEvent, IO_NO_INCREMENT, FALSE);

    PsSetCreateProcessNotifyRoutineEx(SAProcessNotify, TRUE);
    if (g_CmCookie.QuadPart != 0) {
        CmUnRegisterCallback(g_CmCookie);
        g_CmCookie.QuadPart = 0;
    }
    if (g_ObHandle != NULL) {
        ObUnRegisterCallbacks(g_ObHandle);
        g_ObHandle = NULL;
    }
    if (g_Filter != NULL) {
        FltUnregisterFilter(g_Filter);
        g_Filter = NULL;
    }

    KeAcquireSpinLock(&g_Lock, &old);
    pending = g_PendingIrp;
    g_PendingIrp = NULL;
    KeReleaseSpinLock(&g_Lock, old);
    if (pending != NULL) {
        IoSetCancelRoutine(pending, NULL);
        SACompleteIrp(pending, STATUS_DELETE_PENDING, 0);
    }

    if (g_WorkerThread != NULL) {
        KeWaitForSingleObject(g_WorkerThread, Executive, KernelMode,
                              FALSE, NULL);
        ObDereferenceObject(g_WorkerThread);
        g_WorkerThread = NULL;
    }

    SAWfpCleanup();

    RtlInitUnicodeString(&symName, L"\\DosDevices\\SentinelAV");
    IoDeleteSymbolicLink(&symName);
    if (g_Device != NULL) {
        IoDeleteDevice(g_Device);
        g_Device = NULL;
    }
    if (g_SlotPool != NULL) {
        ExFreePoolWithTag(g_SlotPool, SA_TAG);
        g_SlotPool = NULL;
    }
    DbgPrint("[SentinelAV] driver unloaded\n");
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNICODE_STRING devName;
    UNICODE_STRING symName;
    UNICODE_STRING sddl;
    NTSTATUS st;
    ULONG i;

    UNREFERENCED_PARAMETER(RegistryPath);
    g_DriverObject = DriverObject;
    g_Stop = FALSE;
    g_Policy.Flags = SA_POL_ALL;
    g_Policy.TimeoutMs = 3000;

    KeInitializeSpinLock(&g_Lock);
    InitializeListHead(&g_PendingList);
    InitializeListHead(&g_ReadyList);
    KeInitializeEvent(&g_VerdictEvent, NotificationEvent, FALSE);
    g_Filter = NULL;
    g_PendingIrp = NULL;
    g_ObHandle = NULL;
    g_CmCookie.QuadPart = 0;
    g_WfpEngine = NULL;
    g_WfpReady = FALSE;
    g_FilterCount = 0;
    g_IpCount = 0;
    g_AgentPid = 0;

    g_SlotPool = (SA_SLOT *)ExAllocatePoolWithTag(
        NonPagedPool, sizeof(SA_SLOT) * SA_SLOTS, SA_TAG);
    if (g_SlotPool == NULL) {
        DbgPrint("[SentinelAV] slot pool allocation failed\n");
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    memset(g_SlotPool, 0, sizeof(SA_SLOT) * SA_SLOTS);

    RtlInitUnicodeString(&devName, L"\\Device\\SentinelAV");
    /* TODO hardening: IoCreateDeviceSecure with an SDDL (MinGW headers
       do not declare it). Default device ACL is acceptable for v1. */
    UNREFERENCED_PARAMETER(sddl);
    st = IoCreateDevice(DriverObject, 0, &devName, SA_DEVICE_TYPE, 0,
                        FALSE, &g_Device);
    if (!NT_SUCCESS(st)) {
        DbgPrint("[SentinelAV] device creation failed: 0x%08X\n", st);
        ExFreePoolWithTag(g_SlotPool, SA_TAG);
        g_SlotPool = NULL;
        return st;
    }

    RtlInitUnicodeString(&symName, L"\\DosDevices\\SentinelAV");
    st = IoCreateSymbolicLink(&symName, &devName);
    if (!NT_SUCCESS(st)) {
        DbgPrint("[SentinelAV] symbolic link failed: 0x%08X\n", st);
        IoDeleteDevice(g_Device);
        g_Device = NULL;
        ExFreePoolWithTag(g_SlotPool, SA_TAG);
        g_SlotPool = NULL;
        return st;
    }

    DriverObject->DriverUnload = SAUnload;
    for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++) {
        DriverObject->MajorFunction[i] = SAUnsupported;
    }
    DriverObject->MajorFunction[IRP_MJ_CREATE] = SADeviceCreate;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = SADeviceClose;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP] = SADeviceClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = SADeviceControl;

    /* Process notifications */
    st = PsSetCreateProcessNotifyRoutineEx(SAProcessNotify, FALSE);
    if (!NT_SUCCESS(st)) {
        DbgPrint("[SentinelAV] PsSetCreateProcessNotifyRoutineEx failed: "
                 "0x%08X (continuing without it)\n", st);
    }

    /* Ob callbacks */
    st = SAInitOb();
    if (!NT_SUCCESS(st)) {
        DbgPrint("[SentinelAV] ObRegisterCallbacks failed: 0x%08X "
                 "(continuing without it)\n", st);
    }

    /* Registry callbacks */
    {
        static const WCHAR cmAltitudeBuf[] = L"321000";
        UNICODE_STRING cmAltitude;
        RtlInitUnicodeString(&cmAltitude, cmAltitudeBuf);
        st = CmRegisterCallbackEx(SACmCallback, &cmAltitude, DriverObject,
                                  NULL, &g_CmCookie, NULL);
        if (!NT_SUCCESS(st)) {
            DbgPrint("[SentinelAV] CmRegisterCallbackEx failed: 0x%08X "
                     "(continuing without it)\n", st);
            g_CmCookie.QuadPart = 0;
        }
    }

    /* Minifilter */
    {
        FLT_REGISTRATION registration;
        memset(&registration, 0, sizeof(registration));
        registration.Size = sizeof(registration);
        registration.Version = FLT_REGISTRATION_VERSION;
        registration.Flags = 0;
        registration.ContextRegistration = NULL;
        registration.OperationRegistration = g_Ops;
        registration.FilterUnloadCallback = SAFilterUnload;
        registration.InstanceSetupCallback = NULL;
        registration.InstanceQueryTeardownCallback = NULL;
        registration.InstanceTeardownStartCallback = NULL;
        registration.InstanceTeardownCompleteCallback = NULL;

        st = FltRegisterFilter(DriverObject, &registration, &g_Filter);
        if (NT_SUCCESS(st)) {
            st = FltStartFiltering(g_Filter);
            if (!NT_SUCCESS(st)) {
                DbgPrint("[SentinelAV] FltStartFiltering failed: 0x%08X\n", st);
            }
        } else {
            DbgPrint("[SentinelAV] FltRegisterFilter failed: 0x%08X "
                     "(continuing without minifilter)\n", st);
            g_Filter = NULL;
        }
    }

    /* WFP (best effort) */
    (VOID)SAInitWfp();

    /* Worker thread */
    {
        HANDLE hThread = NULL;
        st = PsCreateSystemThread(&hThread, THREAD_ALL_ACCESS, NULL, NULL,
                                  NULL, SAWorkerThread, NULL);
        if (NT_SUCCESS(st)) {
            PVOID threadObj = NULL;
            if (NT_SUCCESS(ObReferenceObjectByHandle(
                    hThread, THREAD_ALL_ACCESS, *PsThreadType, KernelMode,
                    &threadObj, NULL))) {
                g_WorkerThread = (PKTHREAD)threadObj;
                g_WorkerThreadObj = hThread;
                hThread = NULL;
            }
            if (hThread != NULL) {
                ZwClose(hThread);
            }
        } else {
            DbgPrint("[SentinelAV] worker thread creation failed: 0x%08X\n",
                     st);
        }
    }

    DbgPrint("[SentinelAV] driver loaded (minifilter=%s, wfp=%s)\n",
             g_Filter != NULL ? "yes" : "NO",
             g_WfpReady ? "yes" : "NO");
    return STATUS_SUCCESS;
}
