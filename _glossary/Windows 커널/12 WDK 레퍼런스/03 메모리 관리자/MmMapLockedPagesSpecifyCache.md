---
title: "MmMapLockedPagesSpecifyCache"
ko: "캐시 지정 잠긴 페이지 매핑"
kind: function
summary: "MmMapLockedPagesSpecifyCache 루틴은 MDL이 설명하는 물리 페이지를 가상 주소에 매핑하며, 호출자가 매핑 생성에 사용할 캐시 특성을 지정할 수 있게 한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[MmAllocatePagesForMdl]]", "[[MmAllocatePagesForMdlEx]]", "[[MmBuildMdlForNonPagedPool]]", "[[MmGetSystemAddressForMdlSafe]]", "[[MmProbeAndLockPages]]", "[[MmUnmapLockedPages]]", "[[PreviousMode]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmmaplockedpagesspecifycache"
---

## 공식 설명

> The MmMapLockedPagesSpecifyCache routine maps the physical pages that are described by an MDL to a virtual address, and enables the caller to specify the cache attribute that is used to create the mapping.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `MemoryDescriptorList` | in | A pointer to the MDL that is to be mapped. | [[MmProbeAndLockPages]], [[MmAllocatePagesForMdlEx]], [[MmBuildMdlForNonPagedPool]] |
| `AccessMode` | in | Specifies the access mode in which to map the MDL: KernelMode or UserMode. | [[PreviousMode]], [[PreviousMode]] |
| `CacheType` | in | Specifies a MEMORY_CACHING_TYPE value, which indicates the cache attribute to use to map the MDL. |  |
| `RequestedAddress` | in, optional | If *AccessMode* = UserMode, this parameter specifies the starting user virtual address to map the MDL to, or set to NULL to allow the system to choose the starting address. | [[PreviousMode]] |
| `BugCheckOnFailure` | in | Specifies the behavior of the routine for *AccessMode* = KernelMode if the MDL cannot be mapped because of low system resources. | [[PreviousMode]] |
| `Priority` | in | An MM_PAGE_PRIORITY value that indicates the importance of success when page table entries (PTEs) are scarce. | [[MmGetSystemAddressForMdlSafe]] |

## 반환값

MmMapLockedPagesSpecifyCache returns the starting address of the mapped pages.

## 출처

- Microsoft Learn: [MmMapLockedPagesSpecifyCache](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmmaplockedpagesspecifycache)
