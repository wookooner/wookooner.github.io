---
title: "RtlxUnicodeStringToAnsiSize"
ko: "유니코드→ANSI 변환 크기"
kind: function
summary: "RtlxUnicodeStringToAnsiSize 루틴은 지정한 유니코드 문자열과 동등한 null 종료 ANSI 문자열에 필요한 바이트 수를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlxunicodestringtoansisize"
---

## 공식 설명

> The RtlxUnicodeStringToAnsiSize routine returns the number of bytes required for a null-terminated ANSI string that is equivalent to a specified Unicode string.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `UnicodeString` | in | Pointer to the Unicode string for which to compute the number of bytes required for an equivalent null-terminated ANSI string. |  |

## 반환값

If the Unicode string can be translated into an ANSI string using the current system locale information, RtlxUnicodeStringToAnsiSize returns the number of bytes required for an equivalent null-terminated ANSI string.

## 출처

- Microsoft Learn: [RtlxUnicodeStringToAnsiSize](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlxunicodestringtoansisize)
