---
title: "RtlEnumerateGenericTable"
ko: "제네릭 테이블 요소 열거"
kind: function
summary: "RtlEnumerateGenericTable 루틴은 제네릭 테이블의 요소를 열거하는 데 사용된다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
related: ["[[ExInitializeFastMutex]]", "[[RtlEnumerateGenericTableWithoutSplaying]]", "[[RtlInitializeGenericTable]]", "[[RtlIsGenericTableEmpty]]", "[[RtlNumberGenericTableElements]]", "[[RtlEnumerateGenericTableAvl]]", "[[RTL_AVL_TABLE]]", "[[RTL_GENERIC_TABLE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlenumerategenerictable"
---

## 공식 설명

> The RtlEnumerateGenericTable routine is used to enumerate the elements in a generic table.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | < DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Table` | in | A pointer to the generic table (RTL_GENERIC_TABLE). | [[RTL_GENERIC_TABLE]], [[RtlInitializeGenericTable]] |
| `Restart` | in | Set to TRUE if the enumeration is to start at the first element in the table. |  |

## 반환값

RtlEnumerateGenericTable returns a pointer to the next element, if one exists.

## 출처

- Microsoft Learn: [RtlEnumerateGenericTable](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlenumerategenerictable)
