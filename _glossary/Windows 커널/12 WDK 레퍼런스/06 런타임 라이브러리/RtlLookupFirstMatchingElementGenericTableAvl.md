---
title: "RtlLookupFirstMatchingElementGenericTableAvl"
ko: "첫 일치 요소 검색"
kind: function
summary: "RtlLookupFirstMatchingElementGenericTableAvl 루틴은 트리에서 지정한 데이터와 일치하는 가장 왼쪽 요소를 찾는다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtllookupfirstmatchingelementgenerictableavl"
---

## 공식 설명

> The RtlLookupFirstMatchingElementGenericTableAvl routine finds the left-most element in the tree that matches the indicated data.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows Vista. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Table` | in | A pointer to the generic Adelson-Velsky/Landis (AVL) table (RTL_AVL_TABLE). |  |
| `Buffer` | in | A buffer that contains the search data. |  |
| `RestartKey` | out | On output, contains a search context to use with an enumeration routine, such as RtlEnumerateGenericTableWithoutSplayingAvl. |  |

## 반환값

The RtlLookupFirstMatchingElementGenericTableAvlroutine returns a pointer to the matched data, or NULL if no match was found.

## 출처

- Microsoft Learn: [RtlLookupFirstMatchingElementGenericTableAvl](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtllookupfirstmatchingelementgenerictableavl)
