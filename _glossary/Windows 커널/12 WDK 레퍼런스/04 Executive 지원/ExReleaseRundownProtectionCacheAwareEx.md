---
title: "ExReleaseRundownProtectionCacheAwareEx"
ko: "캐시 인식 런다운 보호 해제(Ex)"
kind: function
summary: "ExReleaseRundownProtectionCacheAwareEx 함수를 설명하는 항목이다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExAcquireRundownProtectionCacheAware]]", "[[ExAcquireRundownProtectionCacheAwareEx]]", "[[ExAllocateCacheAwareRundownProtection]]", "[[ExFreeCacheAwareRundownProtection]]", "[[ExInitializeRundownProtectionCacheAware]]", "[[ExReInitializeRundownProtectionCacheAware]]", "[[ExReleaseRundownProtectionCacheAware]]", "[[ExRundownCompletedCacheAware]]", "[[ExSizeOfRundownProtectionCacheAware]]", "[[ExWaitForRundownProtectionReleaseCacheAware]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleaserundownprotectioncacheawareex"
---

## 공식 설명

> This topic describes the ExReleaseRundownProtectionCacheAwareEx function.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `RunRef` | in, out | Pointer to the rundown protection object that the function will operate on. | [[ExAllocateCacheAwareRundownProtection]], [[ExInitializeRundownProtectionCacheAware]] |
| `Count` | in | ULONG value specifying the number of references to release. |  |

## 출처

- Microsoft Learn: [ExReleaseRundownProtectionCacheAwareEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleaserundownprotectioncacheawareex)
