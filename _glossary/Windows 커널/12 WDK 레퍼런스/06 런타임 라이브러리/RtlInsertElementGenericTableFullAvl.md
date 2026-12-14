---
title: "RtlInsertElementGenericTableFullAvl"
ko: "AVL 테이블 요소 삽입(Full)"
kind: function
summary: "RtlInsertElementGenericTableFullAvl 루틴은 제네릭 테이블에 새 항목을 추가한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinsertelementgenerictablefullavl"
---

## 공식 설명

> The RtlInsertElementGenericTableFullAvl routine adds a new entry to a generic table.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | < DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows XP and later versions of the Windows operating systems. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Table` | in | Pointer to a generic Adelson-Velsky/Landis (AVL) table (RTL_AVL_TABLE) that was initialized by a call to RtlInitializeGenericTableAvl. |  |
| `Buffer` | in | A caller-allocated buffer that contains the user data to copy into the new element. |  |
| `BufferSize` | in | Size in bytes of data in Buffer. |  |
| `NewElement` | out, optional | On output, a value of TRUE means the insertion of the new element in the generic table was successful. |  |
| `NodeOrParent` | in | The search result of a previous call to RtlLookupElementGenericTableFullAvl. |  |
| `SearchResult` | in | A pointer to a table entry. |  |

## 반환값

RtlInsertElementGenericTableFullAvl returns a pointer to the user data for the newly inserted entry, or the user data for a matching entry that is already in the generic table.

## 출처

- Microsoft Learn: [RtlInsertElementGenericTableFullAvl](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinsertelementgenerictablefullavl)
