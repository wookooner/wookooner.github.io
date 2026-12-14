---
title: "KfReleaseSpinLock"
ko: "스핀 락 해제 및 IRQL 복원"
kind: function
summary: "KfReleaseSpinLock 루틴은 스핀 락을 해제하고 호출자가 실행되던 원래 IRQL을 복원한다."
defined_in: "wdm.h · hal.dll"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeAcquireSpinLock]]", "[[KeInitializeSpinLock]]", "[[KeReleaseSpinLock]]", "[[KfAcquireSpinLock]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kfreleasespinlock"
---

## 공식 설명

> The KfReleaseSpinLock routine releases a spin lock and restores the original IRQL at which the caller was running.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 라이브러리 | hal.dll |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SpinLock` |  |  |  |
| `NewIrql` |  |  |  |

## 출처

- Microsoft Learn: [KfReleaseSpinLock](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kfreleasespinlock)
