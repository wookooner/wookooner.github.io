---
title: "ExQueryTimerResolution"
ko: "타이머 해상도 조회"
kind: function
summary: "ExQueryTimerResolution 루틴은 시스템 클록이 지원하는 타이머 해상도의 범위를 보고한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exquerytimerresolution"
---

## 공식 설명

> The ExQueryTimerResolution routine reports the range of timer resolutions that are supported by the system clock.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | Ntoskrnl.lib |
| 최소 지원 | Available starting with Windows 8. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `MaximumTime` | out | A pointer to a location to which the routine writes the maximum time interval, in 100-nanosecond units, between successive ticks of the system clock. |  |
| `MinimumTime` | out | A pointer to a location to which the routine writes the minimum time interval, in 100-nanosecond units, between successive ticks of the system clock. |  |
| `CurrentTime` | out | A pointer to a location to which the routine writes the current time interval, in 100-nanosecond units, between successive ticks of the system clock. |  |

## 출처

- Microsoft Learn: [ExQueryTimerResolution](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exquerytimerresolution)
