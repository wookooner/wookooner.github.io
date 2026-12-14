---
title: "RtlFreeAnsiString"
ko: "ANSI 문자열 저장소 해제"
kind: function
summary: "RtlFreeAnsiString 루틴은 RtlUnicodeStringToAnsiString이 할당한 저장소를 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfreeansistring"
---

## 공식 설명

> The RtlFreeAnsiString routine releases storage that was allocated by RtlUnicodeStringToAnsiString.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `AnsiString` | in, out | Pointer to the ANSI string buffer previously allocated by RtlUnicodeStringToAnsiString. |  |

## 반환값

None

## 출처

- Microsoft Learn: [RtlFreeAnsiString](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfreeansistring)
