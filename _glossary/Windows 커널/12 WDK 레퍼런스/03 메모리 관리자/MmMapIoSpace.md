---
title: "MmMapIoSpace"
ko: "물리 주소를 시스템 공간에 매핑"
kind: function
summary: "MmMapIoSpace 루틴은 지정한 물리 주소 범위를 비페이지 시스템 공간에 매핑한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[MmAllocateContiguousMemory]]", "[[MmAllocateNonCachedMemory]]", "[[MmMapLockedPages]]", "[[MmUnmapIoSpace]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmmapiospace"
---

## 공식 설명

> The MmMapIoSpace routine maps the given physical address range to nonpaged system space.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PhysicalAddress` | in | Specifies the starting physical address of the I/O range to be mapped. |  |
| `NumberOfBytes` | in | Specifies a value greater than zero, indicating the number of bytes to be mapped. |  |
| `CacheType` | in | Specifies a MEMORY_CACHING_TYPE value, which indicates the cache attribute to use to map the physical address range. |  |

## 반환값

MmMapIoSpace returns the base virtual address that maps the base physical address for the range.

## 출처

- Microsoft Learn: [MmMapIoSpace](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmmapiospace)
