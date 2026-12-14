---
title: "IoReleaseCancelSpinLock"
ko: "취소 스핀 락 해제"
kind: function
summary: "IoReleaseCancelSpinLock 루틴에 대해 더 알아보는 항목이다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IoAcquireCancelSpinLock]]", "[[IoSetCancelRoutine]]", "[[DRIVER_CANCEL]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioreleasecancelspinlock"
---

## 공식 설명

> Learn more about the IoReleaseCancelSpinLock routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | DISPATCH_LEVEL |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irql` | in |  |  |

## 출처

- Microsoft Learn: [IoReleaseCancelSpinLock](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioreleasecancelspinlock)
