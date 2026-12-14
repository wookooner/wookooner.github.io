---
title: "ExAcquireSpinLockExclusive"
ko: "스핀 락 배타 획득"
kind: function
summary: "ExAcquireSpinLockExclusive 루틴은 호출자가 배타적으로 접근하도록 스핀 락을 획득하고 IRQL을 DISPATCH_LEVEL로 올린다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExReleaseSpinLockExclusive]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirespinlockexclusive"
---

## 공식 설명

> The ExAcquireSpinLockExclusive routine acquires a spin lock for exclusive access by the caller, and raises the IRQL to DISPATCH_LEVEL.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SpinLock` | in, out |  |  |

## 반환값

ExAcquireSpinLockExclusive returns the previous IRQL value.

## 출처

- Microsoft Learn: [ExAcquireSpinLockExclusive](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirespinlockexclusive)
