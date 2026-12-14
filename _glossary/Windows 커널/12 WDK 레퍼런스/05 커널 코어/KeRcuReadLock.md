---
title: "KeRcuReadLock"
ko: "RCU 읽기 측 임계 구역 진입"
kind: function
summary: "KeRcuReadLock 함수는 기본 RCU 도메인의 RCU 읽기 측 임계 구역에 진입하여 현재 스레드를 해당 프로세서에 고정하고 선점을 막는다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeRcuReadUnlock]]", "[[KeRcuSynchronize]]", "[[KeSrcuReadLock]]", "[[KeSrcuReadUnlock]]", "[[KeSrcuAllocate]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kercureadlock"
---

## 공식 설명

> The KeRcuReadLock function enters a RCU read-side critical section in the default RCU domain, pinning the current thread to its processor and preventing preemption.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks) |
| 라이브러리 | NtosKrnl.lib |
| 최소 지원 | Windows 11, version 24H2 |

## 출처

- Microsoft Learn: [KeRcuReadLock](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kercureadlock)
