---
title: "MmAllocatePagesForMdlEx"
ko: "MDL용 물리 페이지 할당(Ex)"
kind: function
summary: "MmAllocatePagesForMdlEx 루틴은 비페이지 물리 메모리 페이지를 MDL에 할당하며, MmAllocatePagesForMdl 대신 이 루틴을 사용해야 한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[ExFreePool]]", "[[MmAllocatePagesForMdl]]", "[[MmFreePagesFromMdl]]", "[[MmMapLockedPages]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmallocatepagesformdlex"
---

## 공식 설명

> The MmAllocatePagesForMdlEx routine allocates nonpaged, physical memory pages to an MDL. Use this routine instead of MmAllocatePagesForMdl.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `LowAddress` | in | Specifies the physical address of the start of the first address range from which the allocated pages can come. |  |
| `HighAddress` | in | Specifies the physical address of the end of the first address range that the allocated pages can come from. |  |
| `SkipBytes` | in | Specifies the number of bytes to skip from the start of the previous address range that the allocated pages can come from. *SkipBytes* must be an integer multiple of the virtual memory page size, in bytes. |  |
| `TotalBytes` | in | Specifies the total number of bytes to allocate for the MDL. |  |
| `CacheType` | in | Specifies a MEMORY_CACHING_TYPE value, which indicates the type of caching that is allowed for the requested memory. |  |
| `Flags` | in | Specifies flags for this operation. |  |

## 반환값

MmAllocatePagesForMdlEx returns one of the following: | Return code | Description | |---|---| | MDL pointer | A non-NULL return value is a pointer to an MDL that describes a set of physical pages in the specified address range.

## 출처

- Microsoft Learn: [MmAllocatePagesForMdlEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmallocatepagesformdlex)
