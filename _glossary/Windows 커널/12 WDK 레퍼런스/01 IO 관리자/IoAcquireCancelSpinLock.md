---
title: "IoAcquireCancelSpinLock"
ko: "취소 스핀 락 획득"
kind: function
summary: "IoAcquireCancelSpinLock 루틴에 대해 더 알아보는 항목이다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IoReleaseCancelSpinLock]]", "[[IoSetCancelRoutine]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioacquirecancelspinlock"
---

## 공식 설명

> Learn more about the IoAcquireCancelSpinLock routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irql` | out |  |  |

## 출처

- Microsoft Learn: [IoAcquireCancelSpinLock](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioacquirecancelspinlock)
