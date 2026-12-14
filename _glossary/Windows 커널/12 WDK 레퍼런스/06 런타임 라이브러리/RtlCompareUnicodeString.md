---
title: "RtlCompareUnicodeString"
ko: "유니코드 문자열 비교"
kind: function
summary: "RtlCompareUnicodeString 루틴은 두 유니코드 문자열을 비교한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcompareunicodestring"
---

## 공식 설명

> The RtlCompareUnicodeString routine compares two Unicode strings.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `String1` | in | Pointer to the first string. |  |
| `String2` | in | Pointer to the second string. |  |
| `CaseInSensitive` | in | If TRUE, case should be ignored when doing the comparison. |  |

## 반환값

RtlCompareUnicodeString returns a signed value that gives the results of the comparison: Return code Description Zero String1 equals String2.

## 출처

- Microsoft Learn: [RtlCompareUnicodeString](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcompareunicodestring)
