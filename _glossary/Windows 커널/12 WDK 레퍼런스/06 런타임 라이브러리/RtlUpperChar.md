---
title: "RtlUpperChar"
ko: "문자 대문자 변환"
kind: function
summary: "RtlUpperChar 루틴은 지정한 문자를 대문자로 변환한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
related: ["[[RtlUpcaseUnicodeChar]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlupperchar"
---

## 공식 설명

> The RtlUpperChar routine converts the specified character to uppercase.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Character` | in | Specifies the character to convert. |  |

## 반환값

RtlUpperChar returns the uppercase version of the specified character or returns the value specified by the caller for Character if the specified character cannot be converted.

## 출처

- Microsoft Learn: [RtlUpperChar](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlupperchar)
