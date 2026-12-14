---
title: "ExAcquireRundownProtectionCacheAware"
ko: "캐시 인식 런다운 보호 획득"
kind: function
summary: "ExAcquireRundownProtectionCacheAware 함수를 설명하는 항목이다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExAcquireRundownProtectionCacheAwareEx]]", "[[ExAllocateCacheAwareRundownProtection]]", "[[ExFreeCacheAwareRundownProtection]]", "[[ExInitializeRundownProtectionCacheAware]]", "[[ExReInitializeRundownProtectionCacheAware]]", "[[ExReleaseRundownProtectionCacheAware]]", "[[ExReleaseRundownProtectionCacheAwareEx]]", "[[ExRundownCompletedCacheAware]]", "[[ExSizeOfRundownProtectionCacheAware]]", "[[ExWaitForRundownProtectionReleaseCacheAware]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirerundownprotectioncacheaware"
---

## 공식 설명

> This topic describes the ExAcquireRundownProtectionCacheAware function.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `RunRefCacheAware` | in, out | Pointer to the opaque EX_RUNDOWN_REF_CACHE_AWARE structure returned by a previous call to ExAllocateCacheAwareRundownProtection or ExInitializeRundownProtectionCacheAware. | [[ExAllocateCacheAwareRundownProtection]], [[ExInitializeRundownProtectionCacheAware]] |

## 반환값

Returns TRUE if rundown protection was acquired and FALSE if rundown is currently active or completed.

## 출처

- Microsoft Learn: [ExAcquireRundownProtectionCacheAware](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirerundownprotectioncacheaware)
