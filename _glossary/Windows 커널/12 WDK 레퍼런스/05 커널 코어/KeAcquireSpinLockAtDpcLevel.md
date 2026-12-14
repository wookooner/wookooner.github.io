---
title: "KeAcquireSpinLockAtDpcLevel"
ko: "DPC 레벨에서 스핀 락 획득"
kind: function
summary: "KeAcquireSpinLockAtDpcLevel 루틴은 호출자가 이미 IRQL >= DISPATCH_LEVEL에서 실행 중일 때 스핀 락을 획득한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeAcquireInStackQueuedSpinLockAtDpcLevel]]", "[[KeAcquireSpinLock]]", "[[KeInitializeSpinLock]]", "[[KeReleaseSpinLock]]", "[[KeReleaseSpinLockFromDpcLevel]]", "[[KeTryToAcquireSpinLockAtDpcLevel]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keacquirespinlockatdpclevel"
---

## 공식 설명

> The KeAcquireSpinLockAtDpcLevel routine acquires a spin lock when the caller is already running at IRQL >= DISPATCH_LEVEL.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SpinLock` | in, out | Pointer to an initialized KSPIN_LOCK spin lock for which the caller must provide the storage. |  |

## 출처

- Microsoft Learn: [KeAcquireSpinLockAtDpcLevel](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keacquirespinlockatdpclevel)
