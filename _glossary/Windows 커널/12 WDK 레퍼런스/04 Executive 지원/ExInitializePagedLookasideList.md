---
title: "ExInitializePagedLookasideList"
ko: "페이지 lookaside 초기화"
kind: function
summary: "ExInitializePagedLookasideList 루틴은 지정한 크기의 페이지 가능 항목을 위한 lookaside 리스트를 초기화한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExAllocateFromPagedLookasideList]]", "[[ExAllocatePoolWithTag]]", "[[ExDeletePagedLookasideList]]", "[[ExFreePool]]", "[[ExFreeToPagedLookasideList]]", "[[ExInitializeLookasideListEx]]", "[[ExInitializeNPagedLookasideList]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinitializepagedlookasidelist"
---

## 공식 설명

> The ExInitializePagedLookasideList routine initializes a lookaside list for pageable entries of the specified size.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Lookaside` | out | A pointer to the PAGED_LOOKASIDE_LIST structure to initialize. |  |
| `Allocate` | in, optional | A pointer to either a caller-supplied function for allocating an entry when the lookaside list is empty, or to NULL. | [[ExAllocateFromPagedLookasideList]] |
| `Free` | in, optional | A pointer to either a caller-supplied function for freeing an entry whenever the lookaside list is full, or to NULL. | [[ExFreeToPagedLookasideList]] |
| `Flags` | in | Starting in Windows 8, this parameter specifies an optional flag value to modify the default behavior of the ExInitializePagedLookasideList routine. |  |
| `Size` | in | Specifies the size in bytes of each entry in the lookaside list. |  |
| `Tag` | in | Specifies the pool tag to use when allocating lookaside list entries. | [[ExAllocatePoolWithTag]] |
| `Depth` | in | Reserved. |  |

## 출처

- Microsoft Learn: [ExInitializePagedLookasideList](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinitializepagedlookasidelist)
