---
title: "KeQueryPerformanceCounter"
ko: "성능 카운터 값/주파수 조회"
kind: function
summary: "wdm.h의 KeQueryPerformanceCounter 루틴은 성능 카운터의 현재 값과 주파수를 가져온다."
defined_in: "wdm.h · Hal.dll"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeQueryInterruptTime]]", "[[KeQueryTickCount]]", "[[KeQueryTimeIncrement]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryperformancecounter"
---

## 공식 설명

> The KeQueryPerformanceCounter routine in wdm.h retrieves the current value and frequency of the performance counter.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | Hal.lib · Hal.dll |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PerformanceFrequency` | out, optional | A pointer to a variable to which KeQueryPerformanceCounter writes the performance counter frequency, in ticks per second. |  |

## 반환값

KeQueryPerformanceCounter returns the performance counter value in units of ticks.

## 출처

- Microsoft Learn: [KeQueryPerformanceCounter](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryperformancecounter)
