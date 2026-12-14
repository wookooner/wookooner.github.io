---
title: "MmMapLockedPagesWithReservedMapping"
ko: "예약 매핑에 잠긴 페이지 매핑"
kind: function
summary: "MmMapLockedPagesWithReservedMapping 루틴은 MmAllocateMappingAddress 루틴이 이전에 예약한 주소 범위의 전체 또는 일부를 매핑한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[IoAllocateMdl]]", "[[MmAllocateMappingAddress]]", "[[MmAllocatePagesForMdl]]", "[[MmAllocatePagesForMdlEx]]", "[[MmFreeMappingAddress]]", "[[MmProbeAndLockPages]]", "[[MmUnmapReservedMapping]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmmaplockedpageswithreservedmapping"
---

## 공식 설명

> The MmMapLockedPagesWithReservedMapping routine maps all or part of an address range that was previously reserved by the MmAllocateMappingAddress routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows XP and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `MappingAddress` | in | Pointer to the beginning of the reserved virtual memory range. | [[MmAllocateMappingAddress]] |
| `PoolTag` | in | Specifies the pool tag for the reserved memory buffer. | [[MmAllocateMappingAddress]] |
| `MemoryDescriptorList` | in | A pointer to the MDL that is to be mapped. | [[MmProbeAndLockPages]], [[MmAllocatePagesForMdlEx]] |
| `CacheType` | in | Specifies the MEMORY_CACHING_TYPE value to use to create the mapping. |  |

## 반환값

MmMapLockedPagesWithReservedMapping returns a pointer to the beginning of the mapped memory, or NULL if the system could not map the memory.

## 출처

- Microsoft Learn: [MmMapLockedPagesWithReservedMapping](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmmaplockedpageswithreservedmapping)
