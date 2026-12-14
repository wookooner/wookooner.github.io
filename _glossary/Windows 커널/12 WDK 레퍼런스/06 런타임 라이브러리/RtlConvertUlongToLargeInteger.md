---
title: "RtlConvertUlongToLargeInteger"
ko: "ULONG을 LARGE_INTEGER로 변환"
kind: function
summary: "RtlConvertUlongToLargeInteger 루틴은 입력 부호 없는 정수를 부호 있는 large integer로 변환하며, Windows XP 이후 버전에서는 이 루틴 대신 __int64의 기본 지원을 사용해야 한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlconvertulongtolargeinteger"
---

## 공식 설명

> The RtlConvertUlongToLargeInteger routine converts the input unsigned integer to a signed large integer. For Windows XP and later versions of Windows, do not use this routine; use the native support for __int64.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `UnsignedInteger` | in | Specifies a value of type ULONG. |  |

## 반환값

RtlConvertUlongToLargeInteger returns the converted large integer.

## 출처

- Microsoft Learn: [RtlConvertUlongToLargeInteger](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlconvertulongtolargeinteger)
