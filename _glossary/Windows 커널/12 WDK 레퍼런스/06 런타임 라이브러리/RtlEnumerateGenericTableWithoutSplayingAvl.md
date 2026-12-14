---
title: "RtlEnumerateGenericTableWithoutSplayingAvl"
ko: "스플레이 없이 AVL 테이블 요소 열거"
kind: function
summary: "RtlEnumerateGenericTableWithoutSplayingAvl 루틴은 제네릭 테이블의 요소를 열거하는 데 사용된다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
related: ["[[RtlEnumerateGenericTableAvl]]", "[[RtlInitializeGenericTableAvl]]", "[[RtlIsGenericTableEmptyAvl]]", "[[RtlNumberGenericTableElementsAvl]]", "[[RtlLookupElementGenericTableFullAvl]]", "[[RtlEnumerateGenericTableWithoutSplaying]]", "[[RTL_AVL_TABLE]]", "[[RTL_GENERIC_TABLE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlenumerategenerictablewithoutsplayingavl"
---

## 공식 설명

> The RtlEnumerateGenericTableWithoutSplayingAvl routine is used to enumerate the elements in a generic table.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Table` | in | A pointer to the generic table (RTL_AVL_TABLE). | [[RTL_AVL_TABLE]], [[RtlInitializeGenericTableAvl]] |
| `RestartKey` | in, out | An address of the element returned by the previous call to RtlEnumerateGenericTableWithoutSplayingAvl. |  |

## 반환값

RtlEnumerateGenericTableWithoutSplayingAvl returns a pointer to the caller-defined structure associated with the element.

## 출처

- Microsoft Learn: [RtlEnumerateGenericTableWithoutSplayingAvl](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlenumerategenerictablewithoutsplayingavl)
