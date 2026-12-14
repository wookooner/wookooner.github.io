---
title: "RtlIsGenericTableEmptyAvl"
ko: "AVL 제네릭 테이블 비어 있는지 확인"
kind: function
summary: "RtlIsGenericTableEmptyAvl 루틴은 제네릭 테이블이 비어 있는지 확인한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlisgenerictableemptyavl"
---

## 공식 설명

> The RtlIsGenericTableEmptyAvl routine determines if a generic table is empty.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows XP. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Table` | in | Pointer to the generic table (RTL_GENERIC_TABLE). |  |

## 반환값

RtlIsGenericTableEmptyAvl returns FALSE if the table contains one or more elements, TRUE otherwise.

## 출처

- Microsoft Learn: [RtlIsGenericTableEmptyAvl](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlisgenerictableemptyavl)
