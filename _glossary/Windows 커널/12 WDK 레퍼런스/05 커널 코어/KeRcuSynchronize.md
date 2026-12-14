---
title: "KeRcuSynchronize"
ko: "RCU 유예 기간 대기"
kind: function
summary: "KeRcuSynchronize 함수는 기본 RCU 도메인에서 유예 기간(grace period)이 경과하기를 기다려 기존의 모든 RCU 읽기 측 임계 구역이 완료되도록 보장한다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeRcuReadLock]]", "[[KeRcuReadUnlock]]", "[[KeSrcuSynchronize]]", "[[KeSrcuAllocate]]", "[[KeSrcuFree]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kercusynchronize"
---

## 공식 설명

> The KeRcuSynchronize function waits for a grace period to elapse in the default RCU domain, ensuring all pre-existing RCU read-side critical sections have completed.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib |
| 최소 지원 | Windows 11, version 24H2 |

## 출처

- Microsoft Learn: [KeRcuSynchronize](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kercusynchronize)
