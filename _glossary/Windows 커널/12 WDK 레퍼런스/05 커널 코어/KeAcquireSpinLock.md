---
title: "KeAcquireSpinLock"
ko: "스핀 락 획득"
kind: function
summary: "KeAcquireSpinLock 루틴은 IRQL을 올려 호출자가 멀티프로세서에서 안전하게 공유 데이터 접근을 동기화할 수 있도록 스핀 락을 획득한다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeAcquireSpinLockAtDpcLevel]]", "[[KeInitializeSpinLock]]", "[[KeReleaseSpinLock]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keacquirespinlock"
---

## 공식 설명

> The KeAcquireSpinLock routine acquires a spin lock so the caller can synchronize access to shared data in a multiprocessor-safe way by raising IRQL.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | Hal.lib |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SpinLock` |  |  |  |
| `OldIrql` |  |  |  |

## 출처

- Microsoft Learn: [KeAcquireSpinLock](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keacquirespinlock)
