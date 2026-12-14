---
title: "RtlAnsiStringToUnicodeString"
ko: "ANSI 문자열을 유니코드로 변환"
kind: function
summary: "RtlAnsiStringToUnicodeString은 지정한 ANSI 원본 문자열을 유니코드 문자열로 변환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[RtlAnsiStringToUnicodeSize]]", "[[RtlFreeUnicodeString]]", "[[RtlInitAnsiString]]", "[[RtlUnicodeStringToAnsiString]]", "[[RtlMultiByteToUnicodeSize]]", "[[RtlMultiByteToUnicodeN]]", "[[UNICODE_STRING]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlansistringtounicodestring"
---

## 공식 설명

> RtlAnsiStringToUnicodeString converts the given ANSI source string into a Unicode string.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DestinationString` | in, out | Pointer to a UNICODE_STRING structure to hold the converted Unicode string. | [[UNICODE_STRING]] |
| `SourceString` | in | Pointer to the ANSI string to be converted to Unicode. |  |
| `AllocateDestinationString` | in | Specifies if this routine should allocate the buffer space for the destination string. | [[RtlFreeUnicodeString]] |

## 반환값

If the conversion succeeds, RtlAnsiStringToUnicodeString returns STATUS_SUCCESS.

## 출처

- Microsoft Learn: [RtlAnsiStringToUnicodeString](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlansistringtounicodestring)
