---
title: "MmAllocateMappingAddress"
ko: "시스템 가상 주소 범위 예약"
kind: function
summary: "MmAllocateMappingAddress 루틴은 지정한 크기의 시스템 가상 주소 공간 범위를 예약한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[MmAllocateMappingAddressEx]]", "[[MmFreeMappingAddress]]", "[[MmMapLockedPagesWithReservedMapping]]", "[[MmUnmapReservedMapping]]", "[[ExAllocatePoolWithTag]]", "[[_POOL_HEADER]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmallocatemappingaddress"
---

## 공식 설명

> The MmAllocateMappingAddress routine reserves a range of system virtual address space of the specified size.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NumberOfBytes` | in | Specifies the number of bytes to reserve. |  |
| `PoolTag` | in | Specifies a four-character tag used to identify the buffer. | [[ExAllocatePoolWithTag]], [[_POOL_HEADER]] |

## 반환값

MmAllocateMappingAddress returns a pointer to the beginning of the reserved memory buffer if the operation is successful; otherwise, it returns NULL.

## 출처

- Microsoft Learn: [MmAllocateMappingAddress](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmallocatemappingaddress)
