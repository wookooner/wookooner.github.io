---
title: "RtlUpcaseUnicodeStringToOemString"
ko: "유니코드→대문자 OEM 변환"
kind: function
summary: "RtlUpcaseUnicodeStringToOemString 루틴은 현재 시스템 OEM 코드 페이지를 사용하여 주어진 유니코드 원본 문자열을 대문자 OEM 문자열로 변환한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlupcaseunicodestringtooemstring"
---

## 공식 설명

> The RtlUpcaseUnicodeStringToOemString routine translates a given Unicode source string into an uppercase OEM string using the current system OEM code page.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DestinationString` |  |  |  |
| `SourceString` | in | Pointer to the Unicode string to be translated. |  |
| `AllocateDestinationString` | in | Set to TRUE if RtlUpcaseUnicodeStringToOemString should allocate the buffer space for the DestinationString, FALSE otherwise. |  |

## 반환값

RtlUpcaseUnicodeStringToOemString returns STATUS_SUCCESS if the string at DestinationString is translated.

## 출처

- Microsoft Learn: [RtlUpcaseUnicodeStringToOemString](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlupcaseunicodestringtooemstring)
