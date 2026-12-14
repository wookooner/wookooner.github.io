---
title: "ExInitializeRundownProtectionCacheAware"
ko: "캐시 인식 런다운 보호 초기화"
kind: function
summary: "ExInitializeRundownProtectionCacheAware 함수를 설명하는 항목이다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExAcquireRundownProtectionCacheAware]]", "[[ExAcquireRundownProtectionCacheAwareEx]]", "[[ExAllocateCacheAwareRundownProtection]]", "[[ExFreeCacheAwareRundownProtection]]", "[[ExReInitializeRundownProtectionCacheAware]]", "[[ExReleaseRundownProtectionCacheAware]]", "[[ExReleaseRundownProtectionCacheAwareEx]]", "[[ExRundownCompletedCacheAware]]", "[[ExSizeOfRundownProtectionCacheAware]]", "[[ExWaitForRundownProtectionReleaseCacheAware]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinitializerundownprotectioncacheaware"
---

## 공식 설명

> This topic describes the ExInitializeRundownProtectionCacheAware function.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `RunRefCacheAware` | out | Pointer to a caller-supplied buffer where the routine returns an opaque EX_RUNDOWN_REF_CACHE_AWARE structure. |  |
| `RunRefSize` | in | Specifies the size, in bytes, of the rundown protection object. |  |

## 출처

- Microsoft Learn: [ExInitializeRundownProtectionCacheAware](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinitializerundownprotectioncacheaware)
