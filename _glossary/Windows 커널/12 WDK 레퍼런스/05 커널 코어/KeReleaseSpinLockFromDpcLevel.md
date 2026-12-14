---
title: "KeReleaseSpinLockFromDpcLevel"
ko: "IRQL 변경 없이 스핀 락 해제"
kind: function
summary: "KeReleaseSpinLockFromDpcLevel 루틴이 IRQL을 변경하지 않고 executive 스핀 락을 해제하는 방법을 알아본다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeAcquireInStackQueuedSpinLockAtDpcLevel]]", "[[KeAcquireSpinLock]]", "[[KeAcquireSpinLockAtDpcLevel]]", "[[KefReleaseSpinLockFromDpcLevel]]", "[[KeInitializeSpinLock]]", "[[KeReleaseSpinLock]]", "[[KeTryToAcquireSpinLockAtDpcLevel]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kereleasespinlockfromdpclevel"
---

## 공식 설명

> Learn how the KeReleaseSpinLockFromDpcLevel routine releases an executive spin lock without changing the IRQL.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SpinLock` | in, out | Pointer to an executive KSPIN_LOCK spin lock for which the caller provides the storage. |  |

## 출처

- Microsoft Learn: [KeReleaseSpinLockFromDpcLevel](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kereleasespinlockfromdpclevel)
