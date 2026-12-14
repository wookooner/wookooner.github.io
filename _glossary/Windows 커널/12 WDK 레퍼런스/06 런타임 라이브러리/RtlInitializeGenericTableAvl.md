---
title: "RtlInitializeGenericTableAvl"
ko: "AVL 제네릭 테이블 초기화"
kind: function
summary: "RtlInitializeGenericTableAvl 루틴은 AVL(Adelson-Velsky/Landis) 트리를 사용하여 제네릭 테이블을 초기화한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
related: ["[[ExInitializeFastMutex]]", "[[RtlDeleteElementGenericTableAvl]]", "[[RtlEnumerateGenericTableAvl]]", "[[RtlGetElementGenericTableAvl]]", "[[RtlInitializeGenericTable]]", "[[RtlInsertElementGenericTableAvl]]", "[[RtlLookupElementGenericTableAvl]]", "[[RtlNumberGenericTableElementsAvl]]", "[[RTL_AVL_TABLE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinitializegenerictableavl"
---

## 공식 설명

> The RtlInitializeGenericTableAvl routine initializes a generic table using Adelson-Velsky/Landis (AVL) trees.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Table` | out | A pointer to a caller-allocated buffer, which must be at least sizeof(RTL_AVL_TABLE) bytes in size, to contain the initialized generic table structure. | [[RTL_AVL_TABLE]] |
| `CompareRoutine` | in | An entry point of a comparison callback routine, declared as follows: cpp RTL_GENERIC_COMPARE_RESULTS (*PRTL_AVL_COMPARE_ROUTINE) ( __in struct _RTL_AVL_TABLE *Table, __in PVOID FirstStruct, __in PVOID SecondStruct );… |  |
| `AllocateRoutine` | in | An entry point of an allocation callback routine, declared as follows: cpp PVOID (*PRTL_AVL_ALLOCATE_ROUTINE) ( __in struct _RTL_AVL_TABLE *Table, __in CLONG ByteSize ); The *AllocateRoutine* parameters are as follows:… |  |
| `FreeRoutine` | in | An entry point of a deallocation callback routine, declared as follows: cpp VOID (*PRTL_AVL_FREE_ROUTINE) ( __in struct _RTL_AVL_TABLE *Table, __in PVOID Buffer ); The *FreeRoutine* parameters are as follows: ####… |  |
| `TableContext` | in, optional | An optional pointer to a caller-supplied context for the generic table. |  |

## 반환값

None

## 출처

- Microsoft Learn: [RtlInitializeGenericTableAvl](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinitializegenerictableavl)
