---
title: "ExAcquireSpinLockShared"
ko: "스핀 락 공유 획득"
kind: function
summary: "ExAcquireSpinLockShared 루틴은 호출자가 공유 방식으로 접근하도록 스핀 락을 획득하고 IRQL을 DISPATCH_LEVEL로 올린다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExReleaseSpinLockShared]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirespinlockshared"
---

## 공식 설명

> The ExAcquireSpinLockShared routine acquires a spin lock for shared access by the caller, and raises the IRQL to DISPATCH_LEVEL.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | DISPATCH_LEVEL (see Remarks) |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SpinLock` | in, out | A pointer to the spin lock to acquire for shared access. |  |

## 반환값

The ExAcquireSpinLockShared routine returns the previous IRQL value.

## 출처

- Microsoft Learn: [ExAcquireSpinLockShared](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirespinlockshared)
