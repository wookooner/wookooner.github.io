---
title: "RtlAppendStringToString"
ko: "문자열 이어붙이기"
kind: function
summary: "RtlAppendStringToString 루틴은 두 카운티드 문자열을 연결한다. 원본에서 대상 버퍼 길이까지 바이트를 복사한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlappendstringtostring"
---

## 공식 설명

> The RtlAppendStringToString routine concatenates two counted strings. It copies bytes from the source up to the length of the destination buffer.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Destination` | in, out | A pointer to a counted string to which the string at Source should be appended. |  |
| `Source` | in | A pointer to a counted string to be appended to the string at Destination. |  |

## 반환값

The RtlAppendStringToString routine returns STATUS_SUCCESS if it appended the string at Source to the string at Destination.

## 출처

- Microsoft Learn: [RtlAppendStringToString](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlappendstringtostring)
