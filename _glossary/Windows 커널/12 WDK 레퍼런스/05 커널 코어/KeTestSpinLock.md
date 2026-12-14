---
title: "KeTestSpinLock"
ko: "스핀 락 사용 가능 여부 확인"
kind: function
summary: "KeTestSpinLock 루틴은 스핀 락을 사용할 수 있는지 검사한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ketestspinlock"
---

## 공식 설명

> The KeTestSpinLock routine tests for the availability of a spin lock.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Server 2003 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SpinLock` | in | A pointer to a spin lock. |  |

## 반환값

KeTestSpinLock returns FALSE if the spin lock is currently being held.

## 출처

- Microsoft Learn: [KeTestSpinLock](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ketestspinlock)
