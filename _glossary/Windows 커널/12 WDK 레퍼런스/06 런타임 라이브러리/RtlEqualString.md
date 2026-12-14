---
title: "RtlEqualString"
ko: "카운트 문자열 동일 여부 비교"
kind: function
summary: "RtlEqualString 루틴은 두 카운트 문자열이 같은지 비교한다."
defined_in: "ntddk.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlequalstring"
---

## 공식 설명

> The RtlEqualString routine compares two counted strings to determine whether they are equal.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `String1` | in | Pointer to the first string. |  |
| `String2` | in | Pointer to the second string. |  |
| `CaseInSensitive` | in | If TRUE, case should be ignored when doing the comparison. |  |

## 반환값

RtlEqualString returns TRUE if the two strings are equal, otherwise it returns FALSE.

## 출처

- Microsoft Learn: [RtlEqualString](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlequalstring)
