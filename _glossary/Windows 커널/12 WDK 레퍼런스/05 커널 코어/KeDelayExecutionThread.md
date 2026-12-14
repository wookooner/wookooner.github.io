---
title: "KeDelayExecutionThread"
ko: "스레드를 지정 간격 대기시킴"
kind: function
summary: "KeDelayExecutionThread 루틴은 현재 스레드를 지정한 간격 동안 alertable 또는 nonalertable 대기 상태로 둔다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kedelayexecutionthread"
---

## 공식 설명

> The KeDelayExecutionThread routine puts the current thread into an alertable or nonalertable wait state for a specified interval.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `WaitMode` | in | Specifies the processor mode in which the caller is waiting, which can be either KernelMode or UserMode. |  |
| `Alertable` | in | Specifies TRUE if the wait is alertable. |  |
| `Interval` | in | Specifies the absolute or relative time, in units of 100 nanoseconds, for which the wait is to occur. |  |

## 반환값

KeDelayExecutionThread returns one of the following values that describes how the delay was completed: Return code Description STATUS_SUCCESS The delay completed because the specified interval elapsed.

## 출처

- Microsoft Learn: [KeDelayExecutionThread](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kedelayexecutionthread)
