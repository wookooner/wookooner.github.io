---
title: "RtlSecondsSince1980ToTime"
ko: "1980년 기준 초를 시간으로 변환"
kind: function
summary: "RtlSecondsSince1980ToTime 루틴은 1980년 시작 이후 경과 시간(초)을 절대 시스템 시간 값으로 변환한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlsecondssince1980totime"
---

## 공식 설명

> The RtlSecondsSince1980ToTime routine converts the elapsed time, in seconds, since the beginning of 1980 to an absolute system time value.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ElapsedSeconds` | in | Number of seconds from midnight, December 31, 1979, to the current date and time. |  |
| `Time` | out | Pointer to a caller-allocated variable that receives the corresponding current system time. |  |

## 반환값

None

## 출처

- Microsoft Learn: [RtlSecondsSince1980ToTime](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlsecondssince1980totime)
