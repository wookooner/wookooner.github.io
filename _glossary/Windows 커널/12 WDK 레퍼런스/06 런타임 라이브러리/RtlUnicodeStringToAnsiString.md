---
title: "RtlUnicodeStringToAnsiString"
ko: "유니코드를 ANSI 문자열로 변환"
kind: function
summary: "RtlUnicodeStringToAnsiString 루틴은 주어진 유니코드 문자열을 ANSI 문자열로 변환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlunicodestringtoansistring"
---

## 공식 설명

> The RtlUnicodeStringToAnsiString routine converts a given Unicode string into an ANSI string.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DestinationString` | in, out | Pointer to an ANSI_STRING structure to hold the converted ANSI string. |  |
| `SourceString` | in | Pointer to the Unicode source string to be converted to ANSI. |  |
| `AllocateDestinationString` | in | TRUE if this routine is to allocate the buffer space for the DestinationString. |  |

## 반환값

If the conversion succeeds, RtlUnicodeStringToAnsiString returns STATUS_SUCCESS.

## 출처

- Microsoft Learn: [RtlUnicodeStringToAnsiString](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlunicodestringtoansistring)
