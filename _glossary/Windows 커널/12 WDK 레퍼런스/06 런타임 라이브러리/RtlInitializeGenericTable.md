---
title: "RtlInitializeGenericTable"
ko: "제네릭 테이블 초기화"
kind: function
summary: "RtlInitializeGenericTable 루틴은 제네릭 테이블을 초기화한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
related: ["[[ExInitializeFastMutex]]", "[[RtlDeleteElementGenericTable]]", "[[RtlEnumerateGenericTable]]", "[[RtlEnumerateGenericTableWithoutSplaying]]", "[[RtlGetElementGenericTable]]", "[[RtlInsertElementGenericTable]]", "[[RtlLookupElementGenericTable]]", "[[RtlNumberGenericTableElements]]", "[[RtlInitializeGenericTableAvl]]", "[[RTL_AVL_TABLE]]", "[[RTL_GENERIC_TABLE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinitializegenerictable"
---

## 공식 설명

> The RtlInitializeGenericTable routine initializes a generic table.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Table` | out | A pointer to a caller-allocated buffer, which must be at least sizeof(RTL_GENERIC_TABLE) bytes in size, to contain the initialized generic table structure. | [[RTL_GENERIC_TABLE]] |
| `CompareRoutine` | in | An entry point of a comparison callback routine, declared as follows: cpp RTL_GENERIC_COMPARE_RESULTS (*PRTL_GENERIC_COMPARE_ROUTINE) ( __in struct _RTL_GENERIC_TABLE *Table, __in PVOID FirstStruct, __in PVOID… |  |
| `AllocateRoutine` | in | An entry point of an allocation callback routine, declared as follows: cpp PVOID (*PRTL_GENERIC_ALLOCATE_ROUTINE) ( __in struct _RTL_GENERIC_TABLE *Table, __in CLONG ByteSize ); The *AllocateRoutine* parameters are as… |  |
| `FreeRoutine` | in | An entry point of a deallocation callback routine, declared as follows: cpp VOID (*PRTL_GENERIC_FREE_ROUTINE) ( __in struct _RTL_GENERIC_TABLE *Table, __in PVOID Buffer ); The *FreeRoutine* parameters are as follows:… |  |
| `TableContext` | in, optional | An optional pointer to a caller-supplied context for the generic table. |  |

## 반환값

None

## 출처

- Microsoft Learn: [RtlInitializeGenericTable](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinitializegenerictable)
