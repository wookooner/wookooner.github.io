---
title: "KeSetCoalescableTimer"
ko: "병합 가능 타이머 설정"
kind: function
summary: "KeSetCoalescableTimer 루틴은 타이머 객체의 최초 만료 시간과 주기를 설정하고 만료 시간에 허용할 수 있는 지연 정도를 지정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeCancelTimer]]", "[[KeFlushQueuedDpcs]]", "[[KeInitializeDpc]]", "[[KeInitializeTimer]]", "[[KeInitializeTimerEx]]", "[[KeInsertQueueDpc]]", "[[KeSetImportanceDpc]]", "[[KeSetTargetProcessorDpcEx]]", "[[KeSetTimerEx]]", "[[DRIVER_UNLOAD]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesetcoalescabletimer"
---

## 공식 설명

> The KeSetCoalescableTimer routine sets the initial expiration time and period of a timer object and specifies how much delay can be tolerated in the expiration times.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 7. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Timer` | in, out | A pointer to a timer object. | [[KeInitializeTimerEx]], [[KeInitializeTimer]] |
| `DueTime` | in | Specifies an absolute or relative time at which the timer is to expire. |  |
| `Period` | in | Specifies the interval between periodic timer expirations in milliseconds. |  |
| `TolerableDelay` | in | Specifies a tolerance, in milliseconds, for the timer period that *Period* specifies and for the initial time interval that *DueTime* specifies. |  |
| `Dpc` | in, optional | A pointer to a DPC object. | [[KeInitializeDpc]] |

## 반환값

KeSetCoalescableTimer returns TRUE if the timer object was already in the system timer queue.

## 출처

- Microsoft Learn: [KeSetCoalescableTimer](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesetcoalescabletimer)
