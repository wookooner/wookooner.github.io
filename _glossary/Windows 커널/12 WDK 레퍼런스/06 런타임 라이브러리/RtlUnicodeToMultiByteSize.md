---
title: "RtlUnicodeToMultiByteSize"
ko: "멀티바이트 변환 필요 크기"
kind: function
summary: "RtlUnicodeToMultiByteSize 루틴은 지정한 유니코드 문자열의 멀티바이트 변환을 저장하는 데 필요한 바이트 수를 판별한다. 변환은 현재 시스템 ANSI 코드 페이지(ACP)를 사용하는 것으로 가정한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlunicodetomultibytesize"
---

## 공식 설명

> The RtlUnicodeToMultiByteSize routine determines the number of bytes that are required to store the multibyte translation for the specified Unicode string. The translation is assumed to use the current system ANSI code page (ACP).

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `BytesInMultiByteString` | out | Pointer to a caller-allocated variable that receives the number of bytes required to store the translated string. |  |
| `UnicodeString` | in | Pointer to the Unicode string for which the multibyte length is to be calculated. |  |
| `BytesInUnicodeString` | in | Length, in bytes, of the source string. |  |

## 반환값

RtlUnicodeToMultiByteSize returns STATUS_SUCCESS.

## 출처

- Microsoft Learn: [RtlUnicodeToMultiByteSize](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlunicodetomultibytesize)
