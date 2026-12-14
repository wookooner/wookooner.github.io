---
title: "ExRundownCompletedCacheAware"
ko: "캐시 인식 런다운 완료"
kind: function
summary: "ExRundownCompletedCacheAware 함수를 설명하는 항목이다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExAcquireRundownProtectionCacheAware]]", "[[ExAcquireRundownProtectionCacheAwareEx]]", "[[ExAllocateCacheAwareRundownProtection]]", "[[ExFreeCacheAwareRundownProtection]]", "[[ExInitializeRundownProtectionCacheAware]]", "[[ExReInitializeRundownProtectionCacheAware]]", "[[ExReleaseRundownProtectionCacheAware]]", "[[ExReleaseRundownProtectionCacheAwareEx]]", "[[ExSizeOfRundownProtectionCacheAware]]", "[[ExWaitForRundownProtectionReleaseCacheAware]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exrundowncompletedcacheaware"
---

## 공식 설명

> This topic describes the ExRundownCompletedCacheAware function.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `RunRefCacheAware` | in, out | Pointer to the rundown protection object that the function will operate on. | [[ExAllocateCacheAwareRundownProtection]], [[ExInitializeRundownProtectionCacheAware]] |

## 출처

- Microsoft Learn: [ExRundownCompletedCacheAware](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exrundowncompletedcacheaware)
