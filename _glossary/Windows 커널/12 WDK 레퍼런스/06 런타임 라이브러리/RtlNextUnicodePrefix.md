---
title: "RtlNextUnicodePrefix"
ko: "접두사 테이블 요소 열거"
kind: function
summary: "RtlNextUnicodePrefix 루틴은 유니코드 접두사 테이블의 요소를 열거하는 데 사용된다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlnextunicodeprefix"
---

## 공식 설명

> The RtlNextUnicodePrefix routine is used to enumerate the elements in a Unicode prefix table.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PrefixTable` | in | Pointer to the prefix table. |  |
| `Restart` | in | Set to TRUE if the enumeration is to start at the first element in the table. |  |

## 반환값

RtlNextUnicodePrefix returns a pointer to the next element, if one exists.

## 출처

- Microsoft Learn: [RtlNextUnicodePrefix](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlnextunicodeprefix)
