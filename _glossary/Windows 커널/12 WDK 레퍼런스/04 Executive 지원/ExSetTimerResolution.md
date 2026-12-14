---
title: "ExSetTimerResolution"
ko: "타이머 해상도 설정"
kind: function
summary: "ExSetTimerResolution 루틴은 시스템 클록이 인터럽트하는 빈도를 수정한다. 이 루틴은 극도로 주의하여 사용해야 한다(Remarks 절 참조)."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
related: ["[[KeSetTimerEx]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exsettimerresolution"
---

## 공식 설명

> The ExSetTimerResolution routine modifies the frequency at which the system clock interrupts. Use this routine with extreme caution (see the following Remarks section).

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DesiredTime` | in | Specifies the amount of time that should elapse between each timer interrupt, in 100-nanosecond units. |  |
| `SetResolution` | in | If TRUE, the call is a request to set the clock interrupt frequency to the value specified by *DesiredTime*. |  |

## 반환값

ExSetTimerResolution returns the new timer resolution, in 100-nanosecond units.

## 출처

- Microsoft Learn: [ExSetTimerResolution](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exsettimerresolution)
