---
title: "RtlInitAnsiString"
ko: "ANSI 문자열 초기화"
kind: function
summary: "RtlInitAnsiString 루틴은 길이가 있는(counted) ANSI 문자 문자열을 초기화한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[RtlInitString]]", "[[RtlInitUnicodeString]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlinitansistring"
---

## 공식 설명

> The RtlInitAnsiString routine initializes a counted string of ANSI characters.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DestinationString` | out | A pointer to the ANSI_STRING structure to be initialized. |  |
| `SourceString` | in, optional | A pointer to a null-terminated character string. |  |

## 반환값

None

## 출처

- Microsoft Learn: [RtlInitAnsiString](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlinitansistring)
