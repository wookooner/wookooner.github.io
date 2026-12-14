---
title: "RtlMultiByteToUnicodeN"
ko: "멀티바이트를 유니코드로 변환"
kind: function
summary: "RtlMultiByteToUnicodeN 루틴은 현재 시스템 ANSI 코드 페이지(ACP)를 사용하여 지정한 원본 문자열을 유니코드 문자열로 변환한다. 원본 문자열이 반드시 멀티바이트 문자 집합인 것은 아니다."
defined_in: "ntifs.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlmultibytetounicoden"
---

## 공식 설명

> The RtlMultiByteToUnicodeN routine translates the specified source string into a Unicode string, using the current system ANSI code page (ACP). The source string is not necessarily from a multibyte character set.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `UnicodeString` | out | Pointer to a caller-allocated buffer that receives the translated string. |  |
| `MaxBytesInUnicodeString` | in | Maximum number of bytes to be written at UnicodeString. |  |
| `BytesInUnicodeString` | out, optional | Pointer to a caller-allocated variable that receives the length, in bytes, of the translated string. |  |
| `MultiByteString` | in | Pointer to the string to be translated. |  |
| `BytesInMultiByteString` | in | Size, in bytes, of the string at MultiByteString. |  |

## 반환값

RtlMultiByteToUnicodeN returns STATUS_SUCCESS.

## 출처

- Microsoft Learn: [RtlMultiByteToUnicodeN](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlmultibytetounicoden)
