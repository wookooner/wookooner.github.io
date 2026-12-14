---
title: "ExAcquireSpinLockSharedAtDpcLevel"
ko: "스핀 락 공유 획득(DPC 레벨)"
kind: function
summary: "ExAcquireSpinLockSharedAtDpcLevel 루틴에 대해 더 알아보는 항목이다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExReleaseSpinLockSharedFromDpcLevel]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirespinlocksharedatdpclevel"
---

## 공식 설명

> Learn more about the ExAcquireSpinLockSharedAtDpcLevel routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | '>= DISPATCH_LEVEL' |
| 최소 지원 | Windows Vista SP1 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SpinLock` | in, out |  |  |

## 출처

- Microsoft Learn: [ExAcquireSpinLockSharedAtDpcLevel](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirespinlocksharedatdpclevel)
