---
title: "ExTryToAcquireFastMutex"
ko: "빠른 뮤텍스 획득 시도"
kind: function
summary: "ExTryToAcquireFastMutex 루틴에 대해 더 알아보는 항목이다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExAcquireFastMutex]]", "[[ExInitializeFastMutex]]", "[[ExReleaseFastMutex]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-extrytoacquirefastmutex"
---

## 공식 설명

> Learn more about the ExTryToAcquireFastMutex routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FastMutex` | in, out |  |  |

## 반환값

ExTryToAcquireFastMutex returns TRUE if the current thread is given ownership of the fast mutex.

## 출처

- Microsoft Learn: [ExTryToAcquireFastMutex](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-extrytoacquirefastmutex)
