---
title: "MmUnmapReservedMapping"
ko: "예약 매핑 메모리 버퍼 해제"
kind: function
summary: "MmUnmapReservedMapping 루틴은 MmMapLockedPagesWithReservedMapping 루틴이 매핑한 메모리 버퍼의 매핑을 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmunmapreservedmapping"
---

## 공식 설명

> The MmUnmapReservedMapping routine unmaps a memory buffer that was mapped by the MmMapLockedPagesWithReservedMapping routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows XP and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `BaseAddress` | in | Pointer to the beginning of the reserved virtual memory range. |  |
| `PoolTag` | in | Specifies the pool tag for the reserved memory buffer. |  |
| `MemoryDescriptorList` | in | Pointer to the MDL that describes the physical memory mapping. |  |

## 출처

- Microsoft Learn: [MmUnmapReservedMapping](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmunmapreservedmapping)
