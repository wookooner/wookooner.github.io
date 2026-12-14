---
title: "ExInitializeLookasideListEx"
ko: "lookaside 리스트 초기화(Ex)"
kind: function
summary: "ExInitializeLookasideListEx 루틴은 lookaside 리스트를 초기화한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExAllocateFromLookasideListEx]]", "[[ExAllocatePoolWithQuotaTag]]", "[[ExAllocatePoolWithTag]]", "[[ExDeleteLookasideListEx]]", "[[ExFreePool]]", "[[ExFreeToLookasideListEx]]", "[[ExAllocateFromPagedLookasideList]]", "[[ExFreeToPagedLookasideList]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinitializelookasidelistex"
---

## 공식 설명

> The ExInitializeLookasideListEx routine initializes a lookaside list.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows Vista. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Lookaside` | out | A pointer to the LOOKASIDE_LIST_EX structure to initialize. |  |
| `Allocate` | in, optional | A pointer to a caller-supplied LookasideListAllocateEx routine that allocates a new lookaside-list entry. | [[ExAllocateFromLookasideListEx]], [[ExAllocateFromPagedLookasideList]] |
| `Free` | in, optional | A pointer to a caller-supplied LookasideListFreeEx routine that frees a previously allocated lookaside-list entry. | [[ExFreeToPagedLookasideList]] |
| `PoolType` | in | Specifies the pool type of the entries in the lookaside list. |  |
| `Flags` | in | Specifies an optional flag value to modify the default behavior of the *LookasideListAllocateEx* routine. | [[ExAllocatePoolWithQuotaTag]], [[ExAllocatePoolWithTag]] |
| `Size` | in | Specifies the size, in bytes, of each entry in the lookaside list. |  |
| `Tag` | in | Specifies the four-byte pool tag to use to mark the allocated storage for lookaside-list entries. | [[ExAllocatePoolWithTag]] |
| `Depth` | in | Controls the maximum number of items the Lookaside may store. |  |

## 반환값

ExInitializeLookasideListEx returns STATUS_SUCCESS if the call is successful.

## 출처

- Microsoft Learn: [ExInitializeLookasideListEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinitializelookasidelistex)
