---
title: "RtlInsertElementGenericTable"
ko: "제네릭 테이블 요소 삽입"
kind: function
summary: "RtlInsertElementGenericTable 루틴은 제네릭 테이블에 새 요소를 추가한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinsertelementgenerictable"
---

## 공식 설명

> The RtlInsertElementGenericTable routine adds a new element to a generic table.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | < DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Table` | in | Pointer to the generic table (RTL_GENERIC_TABLE). |  |
| `Buffer` | in | Pointer to a caller-allocated buffer containing data to be copied into the new element. |  |
| `BufferSize` | in | Number of bytes to be allocated for caller-supplied data when the new element is inserted. |  |
| `NewElement` | out, optional | Pointer to a variable that receives TRUE if a new element with the data at Buffer was inserted in the generic table; or FALSE if the new element was not inserted. |  |

## 반환값

RtlInsertElementGenericTable returns a pointer to the newly inserted element's associated data, or it returns a pointer to the existing element's data if a matching element already exists in the generic table.

## 출처

- Microsoft Learn: [RtlInsertElementGenericTable](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinsertelementgenerictable)
