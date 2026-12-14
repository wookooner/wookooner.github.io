---
title: "RtlTimeToSecondsSince1980"
ko: "시간을 1980년 기준 초로 변환"
kind: function
summary: "RtlTimeToSecondsSince1980 루틴은 주어진 절대 시스템 시간 값을 1980년 시작 이후 경과 시간(초)으로 변환한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtltimetosecondssince1980"
---

## 공식 설명

> The RtlTimeToSecondsSince1980 routine converts a given absolute system time value to the elapsed time, in seconds, since the beginning of 1980.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Time` | in | Pointer to a variable that specifies the system time value to be converted. |  |
| `ElapsedSeconds` | out | Pointer to a caller-allocated variable that receives the corresponding number of seconds since midnight, December 31, 1979. |  |

## 반환값

RtlTimeToSecondsSince1980 returns TRUE if the input Time falls within a range that it can accurately convert to ElapsedSeconds.

## 출처

- Microsoft Learn: [RtlTimeToSecondsSince1980](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtltimetosecondssince1980)
