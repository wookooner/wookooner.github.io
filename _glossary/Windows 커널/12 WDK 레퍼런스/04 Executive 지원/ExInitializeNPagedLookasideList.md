---
title: "ExInitializeNPagedLookasideList"
ko: "비페이지 lookaside 초기화"
kind: function
summary: "ExInitializeNPagedLookasideList 루틴은 지정한 크기의 비페이지 항목을 위한 lookaside 리스트를 초기화한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExAllocateFromNPagedLookasideList]]", "[[ExAllocatePoolWithTag]]", "[[ExDeleteNPagedLookasideList]]", "[[ExFreePool]]", "[[ExFreeToNPagedLookasideList]]", "[[ExInitializeLookasideListEx]]", "[[ExInitializePagedLookasideList]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinitializenpagedlookasidelist"
---

## 공식 설명

> The ExInitializeNPagedLookasideList routine initializes a lookaside list for nonpaged entries of the specified size.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Lookaside` | out | A pointer to the NPAGED_LOOKASIDE_LIST structure to initialize. |  |
| `Allocate` | in, optional | A pointer to either a caller-supplied function for allocating an entry when the lookaside list is empty, or to NULL. | [[ExAllocateFromNPagedLookasideList]] |
| `Free` | in, optional | A pointer to either a caller-supplied function for freeing an entry whenever the lookaside list is full, or to NULL. | [[ExFreeToNPagedLookasideList]] |
| `Flags` | in | Starting in Windows 8, this parameter specifies an optional flag value to modify the default behavior of the ExInitializeNPagedLookasideList routine. |  |
| `Size` | in | Specifies the size, in bytes, for each nonpaged entry to be allocated subsequently. |  |
| `Tag` | in | Specifies the pool tag to use when allocating lookaside list entries. | [[ExAllocatePoolWithTag]] |
| `Depth` | in | Reserved. |  |

## 출처

- Microsoft Learn: [ExInitializeNPagedLookasideList](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinitializenpagedlookasidelist)
