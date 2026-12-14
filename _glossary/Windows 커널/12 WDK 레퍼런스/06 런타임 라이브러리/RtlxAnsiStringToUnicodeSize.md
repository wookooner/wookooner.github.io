---
title: "RtlxAnsiStringToUnicodeSize"
ko: "ANSI→유니코드 변환 크기"
kind: function
summary: "RtlxAnsiStringToUnicodeSize 루틴은 지정한 ANSI 문자열과 동등한 null 종료 유니코드 문자열에 필요한 바이트 수를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlxansistringtounicodesize"
---

## 공식 설명

> The RtlxAnsiStringToUnicodeSize routine returns the number of bytes that are required for a null-terminated Unicode string that is equivalent to a specified ANSI string.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `AnsiString` | in | Pointer to the ANSI string for which to compute the number of bytes that are required for an equivalent null-terminated Unicode string. |  |

## 반환값

RtlxAnsiStringToUnicodeSize returns the number of bytes that are required for an equivalent null-terminated Unicode string, if the ANSI string can be translated into a Unicode string by using the current system locale information.

## 출처

- Microsoft Learn: [RtlxAnsiStringToUnicodeSize](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlxansistringtounicodesize)
