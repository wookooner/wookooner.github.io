---
title: "RtlOemToUnicodeN"
ko: "OEM→유니코드 변환"
kind: function
summary: "RtlOemToUnicodeN 루틴은 현재 시스템 OEM 코드 페이지를 사용하여 지정한 원본 문자열을 유니코드 문자열로 변환한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtloemtounicoden"
---

## 공식 설명

> The RtlOemToUnicodeN routine translates the specified source string into a Unicode string, using the current system OEM code page.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `UnicodeString` | out | Pointer to a caller-allocated buffer that receives the translated string. |  |
| `MaxBytesInUnicodeString` | in | Maximum number of bytes to be written at UnicodeString. |  |
| `BytesInUnicodeString` | out, optional | Pointer to a caller-allocated variable that receives the length, in bytes, of the translated string. |  |
| `OemString` | in | Pointer to the OEM source string to be translated into Unicode. |  |
| `BytesInOemString` | in | Length, in bytes, of the string at OemString. |  |

## 반환값

RtlOemToUnicodeN returns STATUS_SUCCESS if the full string at OemString was successfully translated and returned at UnicodeString.

## 출처

- Microsoft Learn: [RtlOemToUnicodeN](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtloemtounicoden)
