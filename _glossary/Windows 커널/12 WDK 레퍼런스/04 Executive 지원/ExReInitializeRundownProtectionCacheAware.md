---
title: "ExReInitializeRundownProtectionCacheAware"
ko: "캐시 인식 런다운 재초기화"
kind: function
summary: "ExReInitializeRundownProtectionCacheAware 함수를 설명하는 항목이다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExAcquireRundownProtectionCacheAware]]", "[[ExAcquireRundownProtectionCacheAwareEx]]", "[[ExAllocateCacheAwareRundownProtection]]", "[[ExFreeCacheAwareRundownProtection]]", "[[ExInitializeRundownProtectionCacheAware]]", "[[ExReleaseRundownProtectionCacheAware]]", "[[ExReleaseRundownProtectionCacheAwareEx]]", "[[ExRundownCompletedCacheAware]]", "[[ExSizeOfRundownProtectionCacheAware]]", "[[ExWaitForRundownProtectionReleaseCacheAware]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exreinitializerundownprotectioncacheaware"
---

## 공식 설명

> This topic describes the ExReInitializeRundownProtectionCacheAware function.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `RunRefCacheAware` | in, out | A pointer to a EX_RUNDOWN_REF_CACHE_AWARE structure that was initialized by a previous call to ExAllocateCacheAwareRundownProtection or ExInitializeRundownProtectionCacheAware. | [[ExAllocateCacheAwareRundownProtection]], [[ExInitializeRundownProtectionCacheAware]] |

## 출처

- Microsoft Learn: [ExReInitializeRundownProtectionCacheAware](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exreinitializerundownprotectioncacheaware)
