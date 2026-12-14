---
title: "RtlIntPtrToUnicodeString"
ko: "ULONG_PTR을 유니코드 문자열로"
kind: function
summary: "RtlIntPtrToUnicodeString 루틴은 지정한 ULONG_PTR 값을 지정한 진법으로 그 값을 나타내는 유니코드 문자열로 변환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlintptrtounicodestring"
---

## 공식 설명

> The RtlIntPtrToUnicodeString routine converts a specified ULONG_PTR value to a Unicode string that represents the value in a specified base.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Value` | in | Specifies the ULONG_PTR value to convert. |  |
| `Base` | in, optional | Specifies the base to use when converting Value to a string. |  |
| `String` | in, out | Pointer to a UNICODE_STRING structure that receives the string representation of Value. |  |

## 출처

- Microsoft Learn: [RtlIntPtrToUnicodeString](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlintptrtounicodestring)
