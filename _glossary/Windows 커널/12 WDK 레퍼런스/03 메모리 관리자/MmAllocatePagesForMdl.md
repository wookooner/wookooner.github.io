---
title: "MmAllocatePagesForMdl"
ko: "MDL용 0 초기화 페이지 할당"
kind: function
summary: "MmAllocatePagesForMdl 루틴은 0으로 채워진 비페이지 물리 메모리 페이지를 MDL에 할당한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[ExFreePool]]", "[[MmAllocatePagesForMdlEx]]", "[[MmFreePagesFromMdl]]", "[[MmMapLockedPages]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmallocatepagesformdl"
---

## 공식 설명

> The MmAllocatePagesForMdl routine allocates zero-filled, nonpaged, physical memory pages to an MDL.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `LowAddress` | in | Specifies the physical address of the start of the first address range from which the allocated pages can come. |  |
| `HighAddress` | in | Specifies the physical address of the end of the first address range from which the allocated pages can come. |  |
| `SkipBytes` | in | Specifies the number of bytes to skip from the start of the previous address range from which the allocated pages can come. *SkipBytes* must be an integer multiple of the virtual memory page size, in bytes. |  |
| `TotalBytes` | in | Specifies the total number of bytes to allocate for the MDL. |  |

## 반환값

MmAllocatePagesForMdl returns one of the following: | Return code | Description | |---|---| | MDL pointer | The MDL pointer describes a set of physical pages in the specified address range.

## 출처

- Microsoft Learn: [MmAllocatePagesForMdl](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmallocatepagesformdl)
