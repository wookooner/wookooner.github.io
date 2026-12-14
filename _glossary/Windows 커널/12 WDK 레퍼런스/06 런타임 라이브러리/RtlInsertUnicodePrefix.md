---
title: "RtlInsertUnicodePrefix"
ko: "유니코드 접두사 삽입"
kind: function
summary: "RtlInsertUnicodePrefix 루틴은 유니코드 접두사 테이블에 새 요소를 삽입한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlinsertunicodeprefix"
---

## 공식 설명

> The RtlInsertUnicodePrefix routine inserts a new element into a Unicode prefix table.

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
| `Prefix` | in | Pointer to the name string to be inserted with the element at PrefixTableEntry. |  |
| `PrefixTableEntry` | out | Pointer to caller-allocated storage, which must be at least sizeof(UNICODE_PREFIX_TABLE_ENTRY), for the element to be inserted for the new prefix. |  |

## 반환값

RtlInsertUnicodePrefix returns TRUE if the new element was inserted in the prefix table, or it returns FALSE if a duplicate element already exists in the prefix table.

## 출처

- Microsoft Learn: [RtlInsertUnicodePrefix](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlinsertunicodeprefix)
