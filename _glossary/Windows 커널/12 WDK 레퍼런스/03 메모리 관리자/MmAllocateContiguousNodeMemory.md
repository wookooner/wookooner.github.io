---
title: "MmAllocateContiguousNodeMemory"
ko: "노드 지정 연속 메모리 할당"
kind: function
summary: "MmAllocateContiguousNodeMemory 루틴이 연속된 비페이지 물리 메모리 범위를 할당하고 시스템 주소 공간에 매핑하는 방법을 알아본다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[MmAllocateContiguousMemory]]", "[[MmAllocateContiguousMemorySpecifyCache]]", "[[MmAllocateContiguousMemorySpecifyCacheNode]]", "[[MmFreeContiguousMemory]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmallocatecontiguousnodememory"
---

## 공식 설명

> Learn how the MmAllocateContiguousNodeMemory routine allocates a range of contiguous, nonpaged physical memory and maps it to the system address space.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 8. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NumberOfBytes` | in | The size, in bytes, of the block of contiguous memory to allocate. |  |
| `LowestAcceptableAddress` | in | The lowest valid physical address the caller can use. |  |
| `HighestAcceptableAddress` | in | The highest valid physical address the caller can use. |  |
| `BoundaryAddressMultiple` | in, optional | The physical address multiple that the allocated buffer must not cross. |  |
| `Protect` | in | Flag bits that specify the protection to use for the allocated memory. | [[MmAllocateContiguousMemorySpecifyCache]] |
| `PreferredNode` | in | The preferred node number. |  |

## 반환값

MmAllocateContiguousNodeMemory returns the base virtual address for the allocated memory.

## 출처

- Microsoft Learn: [MmAllocateContiguousNodeMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmallocatecontiguousnodememory)
