---
title: "KeQueryInterruptTimePrecise"
ko: "정밀 시스템 인터럽트 시간 반환"
kind: function
summary: "KeQueryInterruptTimePrecise 루틴은 마이크로초 이내의 정확도로 시스템 인터럽트 시간 카운트의 현재 값을 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryinterrupttimeprecise"
---

## 공식 설명

> The KeQueryInterruptTimePrecise routine returns the current value of the system interrupt time count, with accuracy to within a microsecond.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 8.1. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `QpcTimeStamp` | out | A pointer to a ULONG64 variable into which the routine writes the performance counter value used to interpolate the return value. |  |

## 반환값

The current interrupt-time count in 100-nanosecond units.

## 출처

- Microsoft Learn: [KeQueryInterruptTimePrecise](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryinterrupttimeprecise)
