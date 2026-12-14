---
title: "MmAllocateContiguousMemoryEx"
ko: "물리 연속 메모리 할당(Ex)"
kind: function
summary: "MmAllocateContiguousMemoryEx 함수는 물리적으로 연속된 비페이지 메모리 범위를 할당하고 그 가상 주소를 반환한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[MmFreeContiguousMemory]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmallocatecontiguousmemoryex"
---

## 공식 설명

> The MmAllocateContiguousMemoryEx function allocates a range of physically contiguous non-paged memory and returns its virtual address.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NumberOfBytes` | in | On entry, supplies the number of bytes to allocate. |  |
| `LowestAcceptableAddress` | in | Supplies the lowest physical address which is valid for the allocation. |  |
| `HighestAcceptableAddress` | in | Supplies the highest physical address which is valid for the allocation. |  |
| `BoundaryAddressMultiple` | in | Supplies the physical address multiple this allocation must not cross. |  |
| `PreferredNode` | in | Supplies the preferred node the allocation should be made from if pages are available on that node. |  |
| `Protect` | in | Supplies the desired protection (including cache type) for the mapping. |  |
| `PartitionObject` | in, optional | If specified, supplies a partition object to allocate the physical memory from. |  |
| `Tag` | in | Supplies the tag for the allocation. |  |
| `Flags` | in | Various flags: - MM_ALLOCATE_CONTIGUOUS_MEMORY_FAST_ONLY - Allocate desired contiguous memory only if it can be satisfied quickly. |  |
| `BaseAddress` | out | On success, receives the base virtual address of the contiguous memory. |  |

## 반환값

Returns an NTSTATUS code.

## 출처

- Microsoft Learn: [MmAllocateContiguousMemoryEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmallocatecontiguousmemoryex)
