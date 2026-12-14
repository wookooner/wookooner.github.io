---
title: "RtlIntegerToUnicodeString"
ko: "정수를 유니코드 문자열로 변환"
kind: function
summary: "RtlIntegerToUnicodeString 루틴은 부호 없는 정수 값을 지정한 진법의 하나 이상의 유니코드 문자로 이루어진 null 종료 문자열로 변환한다."
defined_in: "wdm.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlintegertounicodestring"
---

## 공식 설명

> The RtlIntegerToUnicodeString routine converts an unsigned integer value to a null-terminated string of one or more Unicode characters in the specified base.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Value` | in | Specifies the ULONG value to convert. |  |
| `Base` | in, optional | Specifies the base to use when converting Value to a string. |  |
| `String` | in, out | Pointer to a UNICODE_STRING structure that receives the string representation of Value. |  |

## 반환값

RtlIntegerToUnicodeString returns an NTSTATUS value.

## 출처

- Microsoft Learn: [RtlIntegerToUnicodeString](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlintegertounicodestring)
