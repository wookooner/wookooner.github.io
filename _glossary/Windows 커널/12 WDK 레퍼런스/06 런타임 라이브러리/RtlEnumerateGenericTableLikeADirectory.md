---
title: "RtlEnumerateGenericTableLikeADirectory"
ko: "제네릭 테이블 디렉터리식 열거"
kind: function
summary: "RtlEnumerateGenericTableLikeADirectory 루틴은 제네릭 테이블의 요소를 정렬 순서대로 하나씩 반환한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
related: ["[[RtlEnumerateGenericTable]]", "[[RtlEnumerateGenericTableWithoutSplaying]]", "[[RtlGetElementGenericTable]]", "[[RTL_AVL_TABLE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlenumerategenerictablelikeadirectory"
---

## 공식 설명

> The RtlEnumerateGenericTableLikeADirectory routine returns the elements of a generic table, one-by-one, in collation order.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL (See Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Table` | in | A pointer to the Adelson-Velsky/Landis (AVL) table (RTL_AVL_TABLE) that will be enumerated. | [[RTL_AVL_TABLE]] |
| `MatchFunction` | in, optional | A match function that determines which entries to return. |  |
| `MatchData` | in, optional | The data to pass to the match function. |  |
| `NextFlag` | in | If *\*RestartKey* is not NULL, a value of TRUE indicates that the enumeration will skip an element. |  |
| `RestartKey` | in, out | A value that determines where to begin or resume the enumeration of generic table elements. |  |
| `DeleteCount` | in, out | On output, a value that indicates the current count of entries deleted from the table. |  |
| `Buffer` | in | A key expression that determines where to begin the enumeration, when *\*RestartKey* is NULL. |  |

## 반환값

The RtlEnumerateGenericTableLikeADirectory routine returns a pointer to a user-defined structure that is associated with the next table element in the enumeration.

## 출처

- Microsoft Learn: [RtlEnumerateGenericTableLikeADirectory](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlenumerategenerictablelikeadirectory)
