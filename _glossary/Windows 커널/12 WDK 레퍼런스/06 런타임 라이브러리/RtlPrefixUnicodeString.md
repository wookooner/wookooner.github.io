---
title: "RtlPrefixUnicodeString"
ko: "유니코드 문자열 접두사 확인"
kind: function
summary: "RtlPrefixUnicodeString 루틴은 두 유니코드 문자열을 비교하여 한쪽이 다른 쪽의 접두사인지 판별한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlprefixunicodestring"
---

## 공식 설명

> The RtlPrefixUnicodeString routine compares two Unicode strings to determine whether one string is a prefix of the other.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `String1` | in | Pointer to the first string, which might be a prefix of the buffered Unicode string at String2. |  |
| `String2` | in | Pointer to the second string. |  |
| `CaseInSensitive` | in | If TRUE, case should be ignored when doing the comparison. |  |

## 반환값

RtlPrefixUnicodeString returns TRUE if String1 is a prefix of String2.

## 출처

- Microsoft Learn: [RtlPrefixUnicodeString](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlprefixunicodestring)
