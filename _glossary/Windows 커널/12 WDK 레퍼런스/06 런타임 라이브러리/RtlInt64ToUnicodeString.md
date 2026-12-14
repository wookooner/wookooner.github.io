---
title: "RtlInt64ToUnicodeString"
ko: "64비트 정수를 유니코드 문자열로"
kind: function
summary: "RtlInt64ToUnicodeString 루틴은 지정한 부호 없는 64비트 정수 값을 지정한 진법으로 그 값을 나타내는 유니코드 문자열로 변환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlint64tounicodestring"
---

## 공식 설명

> The RtlInt64ToUnicodeString routine converts a specified unsigned 64-bit integer value to a Unicode string that represents the value in a specified base.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Value` | in | Specifies the ULONGLONG value to convert. |  |
| `Base` | in, optional | Specifies the base to use when converting Value to a string. |  |
| `String` | in, out | Pointer to the UNICODE_STRING structure that receives the string representation of Value. |  |

## 반환값

RtlInt64ToUnicodeString returns an NTSTATUS value.

## 출처

- Microsoft Learn: [RtlInt64ToUnicodeString](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlint64tounicodestring)
