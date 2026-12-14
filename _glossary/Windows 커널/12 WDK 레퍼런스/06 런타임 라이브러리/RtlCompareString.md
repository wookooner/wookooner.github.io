---
title: "RtlCompareString"
ko: "카운트 문자열 비교"
kind: function
summary: "RtlCompareString 루틴은 두 개의 카운트 문자열을 비교한다."
defined_in: "ntddk.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlcomparestring"
---

## 공식 설명

> The RtlCompareString routine compares two counted strings.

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

RtlCompareString returns a signed value that gives the results of the comparison: Return code Description Zero String1 equals String2.

## 출처

- Microsoft Learn: [RtlCompareString](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlcomparestring)
