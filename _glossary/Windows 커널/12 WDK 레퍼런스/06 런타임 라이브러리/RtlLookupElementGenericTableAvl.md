---
title: "RtlLookupElementGenericTableAvl"
ko: "AVL 제네릭 테이블 요소 검색"
kind: function
summary: "RtlLookupElementGenericTableAvl 루틴은 제네릭 테이블에서 지정한 데이터와 일치하는 요소를 검색한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
related: ["[[RtlInitializeGenericTableAvl]]", "[[RtlIsGenericTableEmptyAvl]]", "[[RtlNumberGenericTableElementsAvl]]", "[[RtlLookupElementGenericTable]]", "[[RTL_AVL_TABLE]]", "[[RTL_GENERIC_TABLE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtllookupelementgenerictableavl"
---

## 공식 설명

> The RtlLookupElementGenericTableAvl routine searches a generic table for an element that matches the specified data.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | < DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Table` | in | Pointer to the generic Adelson-Velsky/Landis (AVL) table (RTL_AVL_TABLE). | [[RTL_AVL_TABLE]], [[RtlInitializeGenericTableAvl]] |
| `Buffer` | in | A buffer of search data to pass to the *CompareRoutine* that was registered when RtlInitializeGenericTableAvl initialized the generic table. | [[RtlInitializeGenericTableAvl]] |

## 반환값

RtlLookupElementGenericTableAvl returns a pointer to the user data that is associated with the matching element in the generic table, or NULL if the generic table currently has no elements or if no matching element is found.

## 출처

- Microsoft Learn: [RtlLookupElementGenericTableAvl](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtllookupelementgenerictableavl)
