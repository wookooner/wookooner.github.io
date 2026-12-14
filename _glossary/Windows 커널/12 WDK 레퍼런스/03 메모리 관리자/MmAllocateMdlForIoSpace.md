---
title: "MmAllocateMdlForIoSpace"
ko: "I/O 공간용 MDL 할당"
kind: function
summary: "MmAllocateMdlForIoSpace 루틴은 MDL을 할당하고 I/O 주소 공간의 물리 주소 범위 집합을 설명하도록 초기화한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[IoFreeMdl]]", "[[MDL]]", "[[MM_PHYSICAL_ADDRESS_LIST]]", "[[MmMapLockedPagesSpecifyCache]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmallocatemdlforiospace"
---

## 공식 설명

> The MmAllocateMdlForIoSpace routine allocates an MDL and initializes this MDL to describe a set of physical address ranges in I/O address space.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 8. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PhysicalAddressList` | in | A pointer to an array of MM_PHYSICAL_ADDRESS_LIST structures that describe the physical address ranges to include in the allocated MDL. | [[MM_PHYSICAL_ADDRESS_LIST]] |
| `NumberOfEntries` | in | The number of elements in the MM_PHYSICAL_ADDRESS_LIST array pointed to by *PhysicalAddressList*. | [[MM_PHYSICAL_ADDRESS_LIST]] |
| `NewMdl` | out | A pointer to a location to which the routine writes a pointer to the newly allocated MDL. |  |

## 반환값

MmAllocateMdlForIoSpace returns STATUS_SUCCESS if it is successful.

## 출처

- Microsoft Learn: [MmAllocateMdlForIoSpace](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmallocatemdlforiospace)
