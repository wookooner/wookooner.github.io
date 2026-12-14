---
title: "ExLocalTimeToSystemTime"
ko: "로컬 시간을 시스템 시간으로"
kind: function
summary: "ExLocalTimeToSystemTime 루틴은 현재 시간대의 시스템 시간 값을 편향 없는 GreenGMT 값으로 변환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exlocaltimetosystemtime"
---

## 공식 설명

> The ExLocalTimeToSystemTime routine converts a system time value for the current time zone to an unbiased, GreenGMT value.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `LocalTime` | in | A pointer to a variable set to the locale-specific time. |  |
| `SystemTime` | out | A pointer to the returned value for GMT system time. |  |

## 출처

- Microsoft Learn: [ExLocalTimeToSystemTime](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exlocaltimetosystemtime)
