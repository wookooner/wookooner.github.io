---
title: "ExSystemTimeToLocalTime"
ko: "시스템 시간을 로컬 시간으로"
kind: function
summary: "ExSystemTimeToLocalTime 루틴은 GMT 시스템 시간 값을 현재 시간대의 로컬 시스템 시간으로 변환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exsystemtimetolocaltime"
---

## 공식 설명

> The ExSystemTimeToLocalTime routine converts a GMT system time value to the local system time for the current time zone.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SystemTime` | in | A pointer to a variable set to the unbiased, GMT system time. |  |
| `LocalTime` | out | A pointer to the returned value for the current locale. |  |

## 출처

- Microsoft Learn: [ExSystemTimeToLocalTime](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exsystemtimetolocaltime)
