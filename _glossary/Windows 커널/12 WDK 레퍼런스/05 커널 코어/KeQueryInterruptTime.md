---
title: "KeQueryInterruptTime"
ko: "시스템 인터럽트 시간 반환"
kind: function
summary: "KeQueryInterruptTime 루틴은 시스템 클록 틱 이내의 정확도로 시스템 인터럽트 시간 카운트의 현재 값을 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryinterrupttime"
---

## 공식 설명

> The KeQueryInterruptTime routine returns the current value of the system interrupt time count, with accuracy to within system clock tick.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 반환값

KeQueryInterruptTime returns the current interrupt-time count in 100-nanosecond units.

## 출처

- Microsoft Learn: [KeQueryInterruptTime](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryinterrupttime)
