---
title: "RtlTimeToTimeFields"
ko: "시스템 시간을 TIME_FIELDS로"
kind: function
summary: "RtlTimeToTimeFields 루틴은 시스템 시간을 TIME_FIELDS 구조체로 변환한다."
defined_in: "wdm.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtltimetotimefields"
---

## 공식 설명

> The RtlTimeToTimeFields routine converts system time into a TIME_FIELDS structure.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Time` | in | Pointer to a buffer containing the absolute system time as a large integer, accurate to 100-nanosecond resolution. |  |
| `TimeFields` | out | Pointer to a structure of type TIME_FIELDS to contain the returned information. |  |

## 반환값

None

## 출처

- Microsoft Learn: [RtlTimeToTimeFields](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtltimetotimefields)
