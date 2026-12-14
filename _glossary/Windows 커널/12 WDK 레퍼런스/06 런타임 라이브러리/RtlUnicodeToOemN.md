---
title: "RtlUnicodeToOemN"
ko: "유니코드→OEM 변환"
kind: function
summary: "RtlUnicodeToOemN 루틴은 현재 시스템 OEM 코드 페이지를 사용하여 주어진 유니코드 문자열을 OEM 문자열로 변환한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlunicodetooemn"
---

## 공식 설명

> The RtlUnicodeToOemN routine translates a given Unicode string to an OEM string, using the current system OEM code page.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `OemString` | out | Pointer to a caller-allocated buffer to receive the translated string. |  |
| `MaxBytesInOemString` | in | Maximum number of bytes to be written to OemString. |  |
| `BytesInOemString` | out, optional | Pointer to a caller-allocated variable that receives the number of bytes in the translated string. |  |
| `UnicodeString` | in | Pointer to the Unicode source string to be translated. |  |
| `BytesInUnicodeString` | in | Size, in bytes, of the string at UnicodeString. |  |

## 반환값

RtlUnicodeToOemN returns STATUS_SUCCESS if the full string at UnicodeString was translated and returned at OemString.

## 출처

- Microsoft Learn: [RtlUnicodeToOemN](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlunicodetooemn)
