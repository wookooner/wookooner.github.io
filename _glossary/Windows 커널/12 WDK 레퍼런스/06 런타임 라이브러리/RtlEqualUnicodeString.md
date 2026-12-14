---
title: "RtlEqualUnicodeString"
ko: "유니코드 문자열 동일 여부 비교"
kind: function
summary: "RtlEqualUnicodeString 루틴은 두 유니코드 문자열을 비교하여 같은지 판단한다."
defined_in: "wdm.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlequalunicodestring"
---

## 공식 설명

> The RtlEqualUnicodeString routine compares two Unicode strings to determine whether they are equal.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `String1` | in | Pointer to the first Unicode string. |  |
| `String2` | in | Pointer to the second Unicode string. |  |
| `CaseInSensitive` | in | If TRUE, case should be ignored when doing the comparison. |  |

## 반환값

RtlEqualUnicodeString returns TRUE if the two Unicode strings are equal; otherwise, it returns FALSE.

## 출처

- Microsoft Learn: [RtlEqualUnicodeString](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlequalunicodestring)
