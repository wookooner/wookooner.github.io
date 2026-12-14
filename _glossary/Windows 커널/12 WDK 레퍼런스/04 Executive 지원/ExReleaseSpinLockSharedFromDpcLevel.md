---
title: "ExReleaseSpinLockSharedFromDpcLevel"
ko: "스핀 락 공유 해제(DPC 레벨)"
kind: function
summary: "ExReleaseSpinLockSharedFromDpcLevel 루틴에 대해 더 알아보는 항목이다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExAcquireSpinLockSharedAtDpcLevel]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleasespinlocksharedfromdpclevel"
---

## 공식 설명

> Learn more about the ExReleaseSpinLockSharedFromDpcLevel routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | '>= DISPATCH_LEVEL' |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SpinLock` | in, out |  |  |

## 출처

- Microsoft Learn: [ExReleaseSpinLockSharedFromDpcLevel](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleasespinlocksharedfromdpclevel)
