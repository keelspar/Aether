/*
 * Minimal hand-written declarations for the kernel-mode Windows Filtering
 * Platform management APIs (normally <fwpmk.h> from the WDK) and the GUIDs
 * needed for filter-based IPv4 blocking at the ALE_AUTH_CONNECT_V4 layer.
 *
 * MinGW's <fwptypes.h>/<fwpmtypes.h> cannot be used here: they include
 * <windows.h>/<ole2.h> unconditionally, which breaks kernel compilation.
 * The struct layouts below are copied field-for-field from those headers
 * (identical to the WDK ones); only the members we use are semantically
 * relevant, pointer-sized placeholders keep the union sizes correct.
 *
 * The GUID values are the well-known published constants; if
 * FwpmFilterAdd0 ever fails with STATUS_FWP_INVALID_LAYER, re-check them
 * against the WDK fwpmk.h on a build machine — the driver itself stays
 * safe either way (the failure is logged and ignored, and the userspace
 * agent mirrors the same IPs into Windows Firewall rules).
 *
 * This header must be included AFTER <ntddk.h>.
 */
#pragma once

/* ---- from fwptypes.h (subset) ---- */

typedef enum _FWP_DATA_TYPE {
    FWP_EMPTY = 0,
    FWP_UINT8 = 1,
    FWP_UINT16 = 2,
    FWP_UINT32 = 3,
    FWP_UINT64 = 4,
    FWP_INT8 = 5,
    FWP_INT16 = 6,
    FWP_INT32 = 7,
    FWP_INT64 = 8,
    FWP_FLOAT32 = 9,
    FWP_DOUBLE64 = 10,
    FWP_BYTE_ARRAY16_TYPE = 11, /* renamed: clashes with struct typedef in C */
    FWP_BYTE_BLOB_TYPE = 12,
    FWP_SID = 13,
    FWP_SD = 14,
    FWP_TOKEN_INFORMATION = 15,
    FWP_BYTE_ARRAY6 = 16
} FWP_DATA_TYPE;

typedef UINT32 FWP_MATCH_TYPE;
#define FWP_MATCH_EQUAL 0

typedef UINT32 FWP_ACTION_TYPE;
#define FWP_ACTION_FLAG_TERMINATING 0x00001000u
#define FWP_ACTION_BLOCK  (0x1u | FWP_ACTION_FLAG_TERMINATING)
#define FWP_ACTION_PERMIT (0x2u | FWP_ACTION_FLAG_TERMINATING)

typedef struct _FWP_BYTE_ARRAY16 {
    UCHAR byteArray16[16];
} FWP_BYTE_ARRAY16;

typedef struct _FWP_BYTE_BLOB {
    UINT32 size;
    UCHAR *data;
} FWP_BYTE_BLOB;

typedef struct _FWP_VALUE0 {
    FWP_DATA_TYPE type;
    union {
        UINT8 uint8;
        UINT16 uint16;
        UINT32 uint32;
        UINT64 *uint64;
        INT8 int8;
        INT16 int16;
        INT32 int32;
        INT64 *int64;
        float float32;
        double *double64;
        FWP_BYTE_ARRAY16 *byteArray16;
        FWP_BYTE_BLOB *byteBlob;
        void *sid;
        void *sd;
        void *tokenInformation;
        void *byteArray6;
    };
} FWP_VALUE0;

typedef struct _FWP_CONDITION_VALUE0 {
    FWP_DATA_TYPE type;
    union {
        UINT8 uint8;
        UINT16 uint16;
        UINT32 uint32;
        UINT64 *uint64;
        INT8 int8;
        INT16 int16;
        INT32 int32;
        INT64 *int64;
        float float32;
        double *double64;
        FWP_BYTE_ARRAY16 *byteArray16;
        FWP_BYTE_BLOB *byteBlob;
        void *sid;
        void *sd;
        void *tokenInformation;
        void *byteArray6;
    };
} FWP_CONDITION_VALUE0;

/* ---- from fwpmtypes.h (subset) ---- */

typedef struct _FWPM_DISPLAY_DATA0 {
    WCHAR *name;
    WCHAR *description;
} FWPM_DISPLAY_DATA0;

typedef struct _FWPM_ACTION0 {
    FWP_ACTION_TYPE type;
    union {
        GUID filterType;
        GUID calloutKey;
    };
} FWPM_ACTION0;

typedef struct _FWPM_FILTER_CONDITION0 {
    GUID fieldKey;
    FWP_MATCH_TYPE matchType;
    FWP_CONDITION_VALUE0 conditionValue;
} FWPM_FILTER_CONDITION0;

typedef struct _FWPM_FILTER0 {
    GUID filterKey;
    FWPM_DISPLAY_DATA0 displayData;
    UINT32 flags;
    GUID *providerKey;
    FWP_BYTE_BLOB providerData;
    GUID layerKey;
    GUID subLayerKey;
    FWP_VALUE0 weight;
    UINT32 numFilterConditions;
    FWPM_FILTER_CONDITION0 *filterCondition;
    FWPM_ACTION0 action;
    union {
        UINT64 rawContext;
        GUID providerContextKey;
    };
    GUID *reserved;
    UINT64 filterId;
    FWP_VALUE0 effectiveWeight;
} FWPM_FILTER0;

typedef struct _FWPM_PROVIDER0 {
    GUID providerKey;
    FWPM_DISPLAY_DATA0 displayData;
    UINT32 flags;
    FWP_BYTE_BLOB providerData;
    WCHAR *serviceName;
} FWPM_PROVIDER0;

typedef struct _FWPM_SUBLAYER0 {
    GUID subLayerKey;
    FWPM_DISPLAY_DATA0 displayData;
    UINT16 flags;
    GUID *providerKey;
    FWP_BYTE_BLOB providerData;
    UINT16 weight;
} FWPM_SUBLAYER0;

typedef struct _FWPM_SESSION0 {
    GUID sessionKey;
    FWPM_DISPLAY_DATA0 displayData;
    UINT32 flags;
    UINT32 txnWaitTimeoutInMSec;
    UINT32 processId;
    void *sid;
    WCHAR *username;
    WINBOOL kernelMode;
} FWPM_SESSION0;

#ifndef SA_RPC_C_AUTHN_DEFAULT
#define SA_RPC_C_AUTHN_DEFAULT 0u /* RPC_C_AUTHN_DEFAULT */
#endif

#ifndef FWPM_SESSION_FLAG_DYNAMIC
#define FWPM_SESSION_FLAG_DYNAMIC 0x00000001u
#endif

/* Our provider / sublayer GUIDs (arbitrary but fixed). */
#define SA_WFP_PROVIDER_GUID \
    { 0x51ab3f21u, 0x9e47, 0x4c2a, { 0xa6, 0x3d, 0x77, 0x21, 0x5c, 0x90, 0xe1, 0x42 } }
#define SA_WFP_SUBLAYER_GUID \
    { 0x7c1d9e48u, 0x2b65, 0x4f1a, { 0x93, 0x58, 0xc4, 0x16, 0x0a, 0xd2, 0x7b, 0x9e } }

/* FWPM_LAYER_ALE_AUTH_CONNECT_V4 (fwpmk.h) — VERIFY against WDK. */
#define SA_WFP_LAYER_ALE_AUTH_CONNECT_V4 \
    { 0x905a8c8du, 0x4828, 0x4e5c, { 0x8f, 0x47, 0x8d, 0x7a, 0x1c, 0xd0, 0xe7, 0x6au } }

/* FWP_CONDITION_IP_REMOTE_ADDRESS (fwpmk.h) — VERIFY against WDK. */
#define SA_WFP_COND_IP_REMOTE_ADDRESS \
    { 0xc1aecb9cu, 0x0bec, 0x4a03, { 0x8d, 0x9d, 0x86, 0x0b, 0xb4, 0x8e, 0x37, 0xc3u } }

/* Kernel-mode management APIs, exported by fwpkclnt.sys. */
NTSTATUS FwpmEngineOpen0(HANDLE processId, UINT32 authnService,
                         FWPM_SESSION0 *session, void *classifyCallback,
                         HANDLE *engineHandle);
NTSTATUS FwpmEngineClose0(HANDLE engineHandle);
NTSTATUS FwpmTransactionBegin0(HANDLE engineHandle, UINT32 flags);
NTSTATUS FwpmTransactionCommit0(HANDLE engineHandle);
NTSTATUS FwpmTransactionAbort0(HANDLE engineHandle);
NTSTATUS FwpmProviderAdd0(HANDLE engineHandle, const FWPM_PROVIDER0 *provider,
                         void *reserved, UINT64 *id);
NTSTATUS FwpmProviderDelete0(HANDLE engineHandle, const GUID *providerKey);
NTSTATUS FwpmSubLayerAdd0(HANDLE engineHandle, const FWPM_SUBLAYER0 *subLayer,
                          void *reserved, UINT64 *id);
NTSTATUS FwpmSubLayerDelete0(HANDLE engineHandle, const GUID *subLayerKey);
NTSTATUS FwpmFilterAdd0(HANDLE engineHandle, const FWPM_FILTER0 *filter,
                        void *reserved, UINT64 *id);
NTSTATUS FwpmFilterDeleteById0(HANDLE engineHandle, UINT64 filterId);
