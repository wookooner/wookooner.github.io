---
title: "KeSetTimerEx"
ko: "확장 타이머 간격 설정"
kind: function
summary: "KeSetTimerEx 루틴은 타이머 객체가 signaled 상태로 설정될 절대 또는 상대 간격을 설정하고, 선택적으로 해당 간격이 만료될 때 실행할 CustomTimerDpc 루틴과 타이머의 반복 간격을 제공한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeCancelTimer]]", "[[KeInitializeDpc]]", "[[KeInitializeTimer]]", "[[KeInitializeTimerEx]]", "[[KeReadStateTimer]]", "[[KeWaitForMultipleObjects]]", "[[KeWaitForSingleObject]]", "[[KeInsertQueueDpc]]", "[[DRIVER_UNLOAD]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesettimerex"
---

## 공식 설명

> The KeSetTimerEx routine sets the absolute or relative interval at which a timer object is to be set to a signaled state, optionally supplies a CustomTimerDpc routine to be executed when that interval expires, and optionally supplies a recurring interval for the timer.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Timer` | in, out | Pointer to a timer object that was initialized with KeInitializeTimer or KeInitializeTimerEx. | [[KeInitializeTimer]], [[KeInitializeTimerEx]] |
| `DueTime` | in | Specifies the absolute or relative time at which the timer is to expire. |  |
| `Period` | in | Specifies an optional recurring interval for the timer in milliseconds. |  |
| `Dpc` | in, optional | Pointer to a DPC object that was initialized by KeInitializeDpc. | [[KeInitializeDpc]] |

## 반환값

If the timer object was already in the system timer queue, KeSetTimerEx returns TRUE.

## 출처

- Microsoft Learn: [KeSetTimerEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesettimerex)
