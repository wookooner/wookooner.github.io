---
title: "MmAllocateNodePagesForMdlEx"
ko: "노드 메모리 및 MDL 할당"
kind: function
summary: "MmAllocateNodePagesForMdlEx 루틴은 이상적인 노드에서 비페이지 물리 메모리를 할당하고 이 메모리를 설명할 MDL 구조체를 할당한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[ExFreePool]]", "[[KeQueryHighestNodeNumber]]", "[[MDL]]", "[[MmAllocatePagesForMdlEx]]", "[[MmFreePagesFromMdl]]", "[[MmMapLockedPagesSpecifyCache]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmallocatenodepagesformdlex"
---

## 공식 설명

> The MmAllocateNodePagesForMdlEx routine allocates nonpaged physical memory from an ideal node, and allocates an MDL structure to describe this memory.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 8. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `LowAddress` | in | The physical address of the start of the first address range from which the allocated pages can come. |  |
| `HighAddress` | in | The physical address of the end of the first address range that the allocated pages can come from. |  |
| `SkipBytes` | in | The number of bytes to skip from the start of the previous address range that the allocated pages can come from. *SkipBytes* must be an integer multiple of the virtual memory page size, in bytes. |  |
| `TotalBytes` | in | The total number of bytes to allocate for the MDL. |  |
| `CacheType` | in | A MEMORY_CACHING_TYPE value, which indicates the type of caching that is allowed for the requested memory. |  |
| `IdealNode` | in | The ideal node number. | [[KeQueryHighestNodeNumber]] |
| `Flags` | in | Flags for this operation. | [[MmAllocatePagesForMdlEx]] |

## 반환값

MmAllocateNodePagesForMdlEx returns a pointer to an MDL structure if it is successful.

## 출처

- Microsoft Learn: [MmAllocateNodePagesForMdlEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmallocatenodepagesformdlex)
