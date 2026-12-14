---
title: "ExAllocateFromLookasideListEx"
ko: "lookaside 리스트에서 할당(Ex)"
kind: function
summary: "ExAllocateFromLookasideListEx 루틴은 지정한 lookaside 리스트에서 첫 번째 항목을 제거하며, 리스트가 비어 있으면 새 항목의 저장소를 동적으로 할당한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatefromlookasidelistex"
---

## 공식 설명

> The ExAllocateFromLookasideListEx routine removes the first entry from the specified lookaside list, or, if the list is empty, dynamically allocates the storage for a new entry.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Vista and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Lookaside` | in, out | A pointer to a LOOKASIDE_LIST_EX structure that describes a lookaside list. |  |

## 반환값

ExAllocateFromLookasideListEx returns a pointer to a lookaside-list entry, if an entry is available in the list or can be dynamically allocated.

## 출처

- Microsoft Learn: [ExAllocateFromLookasideListEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatefromlookasidelistex)
