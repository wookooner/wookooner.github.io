---
title: "RtlUpcaseUnicodeToMultiByteN"
ko: "유니코드→대문자 멀티바이트 변환"
kind: function
summary: "RtlUpcaseUnicodeToMultiByteN 루틴은 현재 시스템 ANSI 코드 페이지(ACP)를 사용하여 지정한 유니코드 문자열을 새 대문자 문자 문자열로 변환한다. 변환된 문자열이 반드시 멀티바이트 문자 집합인 것은 아니다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlupcaseunicodetomultibyten"
---

## 공식 설명

> The RtlUpcaseUnicodeToMultiByteN routine translates the specified Unicode string into a new uppercase character string, using the current system ANSI code page (ACP). The translated string is not necessarily from a multibyte character set.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `MultiByteString` | out | Pointer to a caller-allocated buffer to receive the translated string. |  |
| `MaxBytesInMultiByteString` | in | Maximum number of bytes to be written at MultiByteString. |  |
| `BytesInMultiByteString` | out, optional | Pointer to a caller-allocated variable that receives the length, in bytes, of the translated string. |  |
| `UnicodeString` | in | Pointer to the Unicode source string to be translated. |  |
| `BytesInUnicodeString` | in | Size, in bytes, of the string at UnicodeString. |  |

## 반환값

RtlUpcaseUnicodeToMultiByteN returns STATUS_SUCCESS.

## 출처

- Microsoft Learn: [RtlUpcaseUnicodeToMultiByteN](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlupcaseunicodetomultibyten)
