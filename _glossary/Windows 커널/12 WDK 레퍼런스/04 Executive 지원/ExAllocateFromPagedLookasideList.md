---
title: "ExAllocateFromPagedLookasideList"
ko: "페이지 lookaside에서 할당"
kind: function
summary: "ExAllocateFromPagedLookasideList 루틴은 지정한 lookaside 리스트에서 페이지 항목에 대한 포인터를 반환하거나 새로 할당한 페이지 항목에 대한 포인터를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatefrompagedlookasidelist"
---

## 공식 설명

> The ExAllocateFromPagedLookasideList routine returns a pointer to a paged entry from the given lookaside list, or it returns a pointer to a newly allocated paged entry.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Lookaside` | in, out | A pointer to the PAGED_LOOKASIDE_LIST structure for the lookaside list, which the caller already initialized with ExInitializePagedLookasideList. |  |

## 반환값

ExAllocateFromPagedLookasideList returns a pointer to an entry if one can be allocated.

## 출처

- Microsoft Learn: [ExAllocateFromPagedLookasideList](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatefrompagedlookasidelist)
