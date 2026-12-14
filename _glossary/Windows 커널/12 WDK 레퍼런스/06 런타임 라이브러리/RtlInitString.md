---
title: "RtlInitString"
ko: "8비트 문자 문자열 초기화"
kind: function
summary: "RtlInitString 루틴은 길이가 있는(counted) 8비트 문자 문자열을 초기화한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[RtlInitAnsiString]]", "[[RtlInitUnicodeString]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlinitstring"
---

## 공식 설명

> The RtlInitString routine initializes a counted string of 8-bit characters.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DestinationString` | out | A pointer to the STRING structure to be initialized. |  |
| `SourceString` | in, optional | A pointer to a null-terminated character string. |  |

## 출처

- Microsoft Learn: [RtlInitString](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlinitstring)
