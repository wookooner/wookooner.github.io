---
title: "RtlConvertLongToLargeInteger"
ko: "LONG을 LARGE_INTEGER로 변환"
kind: function
summary: "RtlConvertLongToLargeInteger 루틴은 입력 부호 있는 정수를 부호 있는 large integer로 변환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlconvertlongtolargeinteger"
---

## 공식 설명

> The RtlConvertLongToLargeInteger routine converts the input signed integer to a signed large integer.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SignedInteger` | in | Specifies an integer of type LONG. |  |

## 반환값

RtlConvertLongToLargeInteger returns the large integer result.

## 출처

- Microsoft Learn: [RtlConvertLongToLargeInteger](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlconvertlongtolargeinteger)
