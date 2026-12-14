---
title: "KfAcquireSpinLock"
ko: "스핀 락 획득"
kind: function
summary: "KfAcquireSpinLock 루틴은 IRQL을 올려 호출자가 멀티프로세서에서 안전하게 공유 데이터 접근을 동기화할 수 있도록 스핀 락을 획득한다."
defined_in: "wdm.h · hal.dll"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeAcquireSpinLock]]", "[[KeInitializeSpinLock]]", "[[KeReleaseSpinLock]]", "[[KfReleaseSpinLock]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kfacquirespinlock"
---

## 공식 설명

> The KfAcquireSpinLock routine acquires a spin lock so the caller can synchronize access to shared data in a multiprocessor-safe way by raising IRQL.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 라이브러리 | hal.dll |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SpinLock` |  |  |  |

## 출처

- Microsoft Learn: [KfAcquireSpinLock](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kfacquirespinlock)
