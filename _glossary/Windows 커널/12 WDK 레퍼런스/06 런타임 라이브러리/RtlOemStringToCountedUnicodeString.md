---
title: "RtlOemStringToCountedUnicodeString"
ko: "OEM→카운티드 유니코드 변환"
kind: function
summary: "RtlOemStringToCountedUnicodeString 루틴은 현재 시스템 OEM 코드 페이지를 사용하여 지정한 원본 문자열을 유니코드 문자열로 변환한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtloemstringtocountedunicodestring"
---

## 공식 설명

> The RtlOemStringToCountedUnicodeString routine translates the specified source string into a Unicode string using the current system OEM code page.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DestinationString` |  |  |  |
| `SourceString` | in | Pointer to the OEM string to be translated into Unicode. |  |
| `AllocateDestinationString` | in | Set to TRUE if RtlOemStringToCountedUnicodeString should allocate the buffer space for the DestinationString, FALSE otherwise. |  |

## 반환값

If the operation succeeds, RtlOemStringToCountedUnicodeString returns STATUS_SUCCESS.

## 출처

- Microsoft Learn: [RtlOemStringToCountedUnicodeString](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtloemstringtocountedunicodestring)
