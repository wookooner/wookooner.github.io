---
title: "ExReleaseSpinLockShared"
ko: "스핀 락 공유 해제"
kind: function
summary: "ExReleaseSpinLockShared 루틴은 호출자가 이전에 공유 접근용으로 획득한 스핀 락의 소유권을 해제하고 IRQL을 원래 값으로 복원한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExAcquireSpinLockShared]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleasespinlockshared"
---

## 공식 설명

> The ExReleaseSpinLockShared routine releases ownership of a spin lock that the caller previously acquired for shared access, and restores the IRQL to its original value.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | DISPATCH_LEVEL (see Remarks) |
| 최소 지원 | Available starting with Windows Vista with SP1. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SpinLock` | in, out | A pointer to the spin lock to release. |  |
| `OldIrql` | in | The interrupt request level (IRQL) to restore. | [[ExAcquireSpinLockShared]] |

## 출처

- Microsoft Learn: [ExReleaseSpinLockShared](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleasespinlockshared)
