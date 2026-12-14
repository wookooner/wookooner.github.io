---
title: "RtlRemoveUnicodePrefix"
ko: "접두사 테이블 요소 제거"
kind: function
summary: "RtlRemoveUnicodePrefix 루틴은 접두사 테이블에서 요소를 제거한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlremoveunicodeprefix"
---

## 공식 설명

> The RtlRemoveUnicodePrefix routine removes an element from a prefix table.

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
| `PrefixTableEntry` | in | Pointer to the prefix table element to be deleted. |  |

## 반환값

None

## 출처

- Microsoft Learn: [RtlRemoveUnicodePrefix](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlremoveunicodeprefix)
