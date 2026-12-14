---
title: "RtlTimeFieldsToTime"
ko: "TIME_FIELDS를 시스템 시간으로"
kind: function
summary: "RtlTimeFieldsToTime 루틴은 TIME_FIELDS 정보를 시스템 시간 값으로 변환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtltimefieldstotime"
---

## 공식 설명

> The RtlTimeFieldsToTime routine converts TIME_FIELDS information to a system time value.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `TimeFields` | in | Pointer to a structure of type TIME_FIELDS that contains the time information to be converted. |  |
| `Time` | out | Pointer to a buffer, which is to contain the converted system time value as a large integer. |  |

## 반환값

RtlTimeFieldsToTime returns TRUE if the input TimeFields data was successfully converted.

## 출처

- Microsoft Learn: [RtlTimeFieldsToTime](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtltimefieldstotime)
