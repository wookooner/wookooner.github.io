---
title: "ExAllocateCacheAwareRundownProtection"
ko: "캐시 인식 런다운 보호 할당"
kind: function
summary: "ExAllocateCacheAwareRundownProtection 함수를 설명하는 항목이다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExAcquireRundownProtectionCacheAware]]", "[[ExAcquireRundownProtectionCacheAwareEx]]", "[[ExFreeCacheAwareRundownProtection]]", "[[ExInitializeRundownProtectionCacheAware]]", "[[ExReInitializeRundownProtectionCacheAware]]", "[[ExReleaseRundownProtectionCacheAware]]", "[[ExReleaseRundownProtectionCacheAwareEx]]", "[[ExRundownCompletedCacheAware]]", "[[ExSizeOfRundownProtectionCacheAware]]", "[[ExWaitForRundownProtectionReleaseCacheAware]]", "[[POOL_TYPE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatecacheawarerundownprotection"
---

## 공식 설명

> This topic describes the ExAllocateCacheAwareRundownProtection function.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PoolType` | in | The type of pool memory to allocate. | [[POOL_TYPE]] |
| `PoolTag` | in | A ULONG that specifies the pool tag for the memory allocation. |  |

## 반환값

Returns a pointer to an opaque EX_RUNDOWN_REF_CACHE_AWARE structure or NULL if allocation fails.

## 출처

- Microsoft Learn: [ExAllocateCacheAwareRundownProtection](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatecacheawarerundownprotection)
