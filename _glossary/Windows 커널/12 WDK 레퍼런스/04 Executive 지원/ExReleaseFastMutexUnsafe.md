---
title: "ExReleaseFastMutexUnsafe"
ko: "빠른 뮤텍스 해제(Unsafe)"
kind: function
summary: "ExReleaseFastMutexUnsafe 루틴에 대해 더 알아보는 항목이다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExAcquireFastMutex]]", "[[ExAcquireFastMutexUnsafe]]", "[[ExInitializeFastMutex]]", "[[ExTryToAcquireFastMutex]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleasefastmutexunsafe"
---

## 공식 설명

> Learn more about the ExReleaseFastMutexUnsafe routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | APC_LEVEL |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FastMutex` | in, out |  |  |

## 출처

- Microsoft Learn: [ExReleaseFastMutexUnsafe](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleasefastmutexunsafe)
