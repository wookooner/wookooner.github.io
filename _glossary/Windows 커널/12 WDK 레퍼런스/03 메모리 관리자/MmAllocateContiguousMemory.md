---
title: "MmAllocateContiguousMemory"
ko: "연속 비페이지 메모리 할당"
kind: function
summary: "MmAllocateContiguousMemory 루틴이 연속된 비페이지 물리 메모리 범위를 할당하고 시스템 주소 공간에 매핑하는 방법을 알아본다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[MmAllocateContiguousMemorySpecifyCache]]", "[[MmAllocateNonCachedMemory]]", "[[MmFreeContiguousMemory]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmallocatecontiguousmemory"
---

## 공식 설명

> Learn how the MmAllocateContiguousMemory routine allocates a range of contiguous, nonpaged physical memory and maps it to the system address space.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NumberOfBytes` | in | The size, in bytes, of the block of contiguous memory to allocate. |  |
| `HighestAcceptableAddress` | in | The highest valid physical address the caller can use. |  |

## 반환값

MmAllocateContiguousMemory returns the base virtual address for the allocated memory.

## 출처

- Microsoft Learn: [MmAllocateContiguousMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmallocatecontiguousmemory)
