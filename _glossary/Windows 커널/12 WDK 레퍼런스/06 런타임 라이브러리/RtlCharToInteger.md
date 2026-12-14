---
title: "RtlCharToInteger"
ko: "문자열을 정수로 변환"
kind: function
summary: "RtlCharToInteger 루틴은 단일 바이트 문자 문자열을 지정한 진수의 정수 값으로 변환한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlchartointeger"
---

## 공식 설명

> The RtlCharToInteger routine converts a single-byte character string to an integer value in the specified base.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `String` | in | Pointer to a null-terminated, single-byte character string. |  |
| `Base` | in, optional | Specifies decimal, binary, octal, or hexadecimal base. |  |
| `Value` | out | Pointer to a location to which the converted value is returned. |  |

## 반환값

RtlCharToInteger returns STATUS_SUCCESS if the given character string is converted.

## 출처

- Microsoft Learn: [RtlCharToInteger](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlchartointeger)
