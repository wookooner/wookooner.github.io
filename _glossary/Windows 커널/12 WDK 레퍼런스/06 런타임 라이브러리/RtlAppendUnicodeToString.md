---
title: "RtlAppendUnicodeToString"
ko: "유니코드 문자열을 버퍼에 이어붙임"
kind: function
summary: "RtlAppendUnicodeToString 루틴은 제공한 유니코드 문자열을 버퍼가 있는 유니코드 문자열에 연결한다."
defined_in: "wdm.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlappendunicodetostring"
---

## 공식 설명

> The RtlAppendUnicodeToString routine concatenates the supplied Unicode string to a buffered Unicode string.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Destination` | in, out | A pointer to the buffered string. |  |
| `Source` | in, optional | A pointer to the null-terminated string to append to the Destination string. |  |

## 반환값

RtlAppendUnicodeToString can return one of the following: Return code Description STATUS_SUCCESS The source string was successfully appended to the destination string, and the destination string length was updated to include the appended bytes.

## 출처

- Microsoft Learn: [RtlAppendUnicodeToString](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlappendunicodetostring)
