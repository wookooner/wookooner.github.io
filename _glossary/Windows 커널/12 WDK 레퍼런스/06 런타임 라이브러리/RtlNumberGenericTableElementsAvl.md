---
title: "RtlNumberGenericTableElementsAvl"
ko: "AVL 제네릭 테이블 요소 수"
kind: function
summary: "RtlNumberGenericTableElementsAvl 루틴은 제네릭 테이블의 요소 수를 반환한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlnumbergenerictableelementsavl"
---

## 공식 설명

> The RtlNumberGenericTableElementsAvl routine returns the number of elements in a generic table.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | < DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows XP. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Table` | in | Pointer to the generic table (RTL_AVL_TABLE). |  |

## 반환값

RtlNumberGenericTableElementsAvl returns the number of elements that are currently stored in the table.

## 출처

- Microsoft Learn: [RtlNumberGenericTableElementsAvl](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlnumbergenerictableelementsavl)
