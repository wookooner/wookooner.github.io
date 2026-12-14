---
title: "RtlInitializeUnicodePrefix"
ko: "접두사 테이블 초기화"
kind: function
summary: "RtlInitializeUnicodePrefix 루틴은 접두사 테이블을 초기화한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlinitializeunicodeprefix"
---

## 공식 설명

> The RtlInitializeUnicodePrefix routine initializes a prefix table.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PrefixTable` | out | Pointer to caller-allocated buffer, which must be at least sizeof(UNICODE_PREFIX_TABLE), for the prefix table header. |  |

## 반환값

None

## 출처

- Microsoft Learn: [RtlInitializeUnicodePrefix](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlinitializeunicodeprefix)
