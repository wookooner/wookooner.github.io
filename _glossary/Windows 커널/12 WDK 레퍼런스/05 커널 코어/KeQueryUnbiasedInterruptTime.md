---
title: "KeQueryUnbiasedInterruptTime"
ko: "바이어스 없는 인터럽트 시간 반환"
kind: function
summary: "KeQueryUnbiasedInterruptTime 루틴은 시스템 인터럽트 시간 카운트의 현재 값을 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryunbiasedinterrupttime"
---

## 공식 설명

> The KeQueryUnbiasedInterruptTime routine returns the current value of the system interrupt time count.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 7. |

## 반환값

KeQueryUnbiasedInterruptTime returns the current interrupt time count in 100-nanosecond units.

## 출처

- Microsoft Learn: [KeQueryUnbiasedInterruptTime](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryunbiasedinterrupttime)
