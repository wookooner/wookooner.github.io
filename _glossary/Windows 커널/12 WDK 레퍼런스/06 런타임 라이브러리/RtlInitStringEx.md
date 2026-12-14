---
title: "RtlInitStringEx"
ko: "8비트 문자 문자열 초기화(Ex)"
kind: function
summary: "wdm.h의 RtlInitStringEx 루틴은 길이가 있는(counted) 8비트 문자 문자열을 초기화하며, 원본 문자열을 변경하지 않는다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlinitstringex"
---

## 공식 설명

> The RtlInitStringEx routine in wdm.h initializes a counted string of 8-bit characters. RtlInitStringEx does not alter the source string.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 10. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DestinationString` | out | A pointer to the STRING structure to be initialized. |  |
| `SourceString` | in, optional | A pointer to a null-terminated character string. |  |

## 반환값

Returns STATUS_NAME_TOO_LONG if the SourceString is too long.

## 출처

- Microsoft Learn: [RtlInitStringEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlinitstringex)
