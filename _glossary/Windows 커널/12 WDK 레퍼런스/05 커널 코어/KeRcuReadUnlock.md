---
title: "KeRcuReadUnlock"
ko: "RCU 읽기 측 임계 구역 종료"
kind: function
summary: "KeRcuReadUnlock 함수는 KeRcuReadLock으로 진입했던 기본 RCU 도메인의 RCU 읽기 측 임계 구역을 빠져나온다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeRcuReadLock]]", "[[KeRcuSynchronize]]", "[[KeSrcuReadLock]]", "[[KeSrcuReadUnlock]]", "[[KeSrcuSynchronize]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kercureadunlock"
---

## 공식 설명

> The KeRcuReadUnlock function exits a RCU read-side critical section in the default RCU domain that was previously entered with KeRcuReadLock.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib |
| 최소 지원 | Windows 11, version 24H2 |

## 출처

- Microsoft Learn: [KeRcuReadUnlock](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kercureadunlock)
