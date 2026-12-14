---
title: "RtlCopyString"
ko: "문자열 복사"
kind: function
summary: "RtlCopyString 루틴은 원본 문자열을 대상 문자열로 복사한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlcopystring"
---

## 공식 설명

> The RtlCopyString routine copies a source string to a destination string.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Any level (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DestinationString` | out | A pointer to the destination string buffer. |  |
| `SourceString` | in, optional | A pointer to the source string buffer. |  |

## 반환값

None

## 출처

- Microsoft Learn: [RtlCopyString](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlcopystring)
