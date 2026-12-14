---
title: "RtlAppendUnicodeStringToString"
ko: "유니코드 문자열 이어붙이기"
kind: function
summary: "RtlAppendUnicodeStringToString 루틴은 두 유니코드 문자열을 연결한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlappendunicodestringtostring"
---

## 공식 설명

> The RtlAppendUnicodeStringToString routine concatenates two Unicode strings.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Destination` | in, out | Pointer to a buffered Unicode string. |  |
| `Source` | in | Pointer to the buffered string to be concatenated. |  |

## 반환값

RtlAppendUnicodeStringToString can return one of the following: Return code Description STATUS_SUCCESS The source string was successfully appended to the destination counted string.

## 출처

- Microsoft Learn: [RtlAppendUnicodeStringToString](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlappendunicodestringtostring)
