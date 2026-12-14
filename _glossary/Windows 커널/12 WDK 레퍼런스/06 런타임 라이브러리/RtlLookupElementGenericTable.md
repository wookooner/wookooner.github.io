---
title: "RtlLookupElementGenericTable"
ko: "제네릭 테이블 요소 검색"
kind: function
summary: "RtlLookupElementGenericTable 루틴은 제네릭 테이블에서 지정한 데이터와 일치하는 요소를 검색한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
related: ["[[RTL_AVL_TABLE]]", "[[RTL_GENERIC_TABLE]]", "[[RtlInitializeGenericTable]]", "[[RtlIsGenericTableEmpty]]", "[[RtlNumberGenericTableElements]]", "[[RtlLookupElementGenericTableAvl]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtllookupelementgenerictable"
---

## 공식 설명

> The RtlLookupElementGenericTable routine searches a generic table for an element that matches the specified data.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Table` |  |  |  |
| `Buffer` |  |  |  |

## 반환값

RtlLookupElementGenericTable returns a pointer to the caller-supplied data for the desired element in the generic table.

## 출처

- Microsoft Learn: [RtlLookupElementGenericTable](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtllookupelementgenerictable)
