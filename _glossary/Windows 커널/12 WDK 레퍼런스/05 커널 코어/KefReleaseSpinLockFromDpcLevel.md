---
title: "KefReleaseSpinLockFromDpcLevel"
ko: "IRQL 변경 없이 스핀 락 해제"
kind: function
summary: "KefReleaseSpinLockFromDpcLevel 루틴은 IRQL을 변경하지 않고 executive 스핀 락을 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeAcquireInStackQueuedSpinLockAtDpcLevel]]", "[[KeAcquireSpinLock]]", "[[KeAcquireSpinLockAtDpcLevel]]", "[[KefAcquireSpinLockAtDpcLevel]]", "[[KeInitializeSpinLock]]", "[[KeReleaseSpinLock]]", "[[KeReleaseSpinLockFromDpcLevel]]", "[[KeTryToAcquireSpinLockAtDpcLevel]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kefreleasespinlockfromdpclevel"
---

## 공식 설명

> The KefReleaseSpinLockFromDpcLevel routine releases an executive spin lock without changing the IRQL.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SpinLock` | in, out | Pointer to an executive spin lock for which the caller provides the storage. |  |

## 출처

- Microsoft Learn: [KefReleaseSpinLockFromDpcLevel](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kefreleasespinlockfromdpclevel)
