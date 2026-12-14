---
title: "RtlConvertSidToUnicodeString"
ko: "SID를 유니코드 문자열로 변환"
kind: function
summary: "RtlConvertSidToUnicodeString 루틴은 보안 식별자(SID)의 출력 가능한 유니코드 문자열 표현을 생성한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlconvertsidtounicodestring"
---

## 공식 설명

> The RtlConvertSidToUnicodeString routine generates a printable Unicode string representation of a security identifier (SID).

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `UnicodeString` | in, out | A pointer to a UNICODE_STRING structure to contain the generated Unicode string. |  |
| `Sid` | in | A pointer to the SID structure that is to be converted to Unicode (the SID structure is unaffected). |  |
| `AllocateDestinationString` | in | A Boolean flag that indicates whether this routine will allocate the UnicodeString buffer. |  |

## 반환값

The RtlConvertSidToUnicodeString routine can return one of the following values: Return code Description STATUS_SUCCESS The conversion was successful.

## 출처

- Microsoft Learn: [RtlConvertSidToUnicodeString](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlconvertsidtounicodestring)
