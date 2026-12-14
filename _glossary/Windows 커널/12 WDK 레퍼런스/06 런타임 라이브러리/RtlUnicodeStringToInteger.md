---
title: "RtlUnicodeStringToInteger"
ko: "유니코드 문자열을 정수로 변환"
kind: function
summary: "RtlUnicodeStringToInteger 루틴은 숫자를 나타내는 유니코드 문자열을 그에 해당하는 정수 값으로 변환한다."
defined_in: "wdm.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[RtlIntegerToUnicodeString]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlunicodestringtointeger"
---

## 공식 설명

> The RtlUnicodeStringToInteger routine converts a Unicode string representation of a number to the equivalent integer value.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib (kernel mode); Ntdll.lib (user mode) · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `String` | in | A pointer to a UNICODE_STRING structure that contains the number representation to convert to the equivalent integer value. |  |
| `Base` | in, optional | A numeric value that indicates the base (or radix) of the number that the Unicode string represents. |  |
| `Value` | out | A pointer to a ULONG variable to which RtlUnicodeStringToInteger writes the integer value that results from conversion of the Unicode string. |  |

## 반환값

If the conversion is successful, the RtlUnicodeStringToInteger routine returns STATUS_SUCCESS and sets Value* to the integer value represented by the number in the Unicode string.

## 출처

- Microsoft Learn: [RtlUnicodeStringToInteger](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlunicodestringtointeger)
