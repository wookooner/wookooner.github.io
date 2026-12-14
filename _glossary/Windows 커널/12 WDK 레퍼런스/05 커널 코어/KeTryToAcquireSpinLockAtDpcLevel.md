---
title: "KeTryToAcquireSpinLockAtDpcLevel"
ko: "DPC 레벨 스핀 락 획득 시도"
kind: function
summary: "KeTryToAcquireSpinLockAtDpcLevel 루틴은 DISPATCH_LEVEL에서 스핀 락 획득을 시도한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ketrytoacquirespinlockatdpclevel"
---

## 공식 설명

> The KeTryToAcquireSpinLockAtDpcLevel routine attempts to acquire a spin lock at DISPATCH_LEVEL.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Server 2003 with Service Pack 1 (SP1) and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SpinLock` | in, out | Specifies the spin lock to acquire. |  |

## 반환값

KeTryToAcquireSpinLockAtDpcLevel returns TRUE if the spin lock has been acquired, and FALSE if the spin lock is already being held and cannot be acquired.

## 출처

- Microsoft Learn: [KeTryToAcquireSpinLockAtDpcLevel](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ketrytoacquirespinlockatdpclevel)
