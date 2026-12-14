---
title: "RtlDeleteElementGenericTableAvl"
ko: "AVL 제네릭 테이블 요소 삭제"
kind: function
summary: "RtlDeleteElementGenericTableAvl 루틴은 제네릭 테이블에서 요소를 삭제한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtldeleteelementgenerictableavl"
---

## 공식 설명

> The RtlDeleteElementGenericTableAvl routine deletes an element from a generic table.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows XP. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Table` | in | A pointer to the generic table (RTL_AVL_TABLE). |  |
| `Buffer` | in | A pointer to a caller-allocated buffer containing a value that uniquely identifies the element to be deleted. |  |

## 반환값

RtlDeleteElementGenericTableAvl returns TRUE if the element was successfully deleted, FALSE otherwise.

## 출처

- Microsoft Learn: [RtlDeleteElementGenericTableAvl](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtldeleteelementgenerictableavl)
