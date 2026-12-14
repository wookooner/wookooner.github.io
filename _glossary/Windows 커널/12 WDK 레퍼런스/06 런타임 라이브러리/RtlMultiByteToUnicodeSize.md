---
title: "RtlMultiByteToUnicodeSize"
ko: "유니코드 변환 필요 크기"
kind: function
summary: "RtlMultiByteToUnicodeSize 루틴은 지정한 원본 문자열의 유니코드 변환을 저장하는 데 필요한 바이트 수를 판별한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlmultibytetounicodesize"
---

## 공식 설명

> The RtlMultiByteToUnicodeSize routine determines the number of bytes that are required to store the Unicode translation for the specified source string.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `BytesInUnicodeString` | out | Pointer to a caller-allocated variable that receives the number of bytes that are required to store the translated string. |  |
| `MultiByteString` | in | Pointer to the source string for which the Unicode length is to be calculated. |  |
| `BytesInMultiByteString` | in | Length, in bytes, of the source string. |  |

## 반환값

RtlMultiByteToUnicodeSize returns STATUS_SUCCESS.

## 출처

- Microsoft Learn: [RtlMultiByteToUnicodeSize](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlmultibytetounicodesize)
