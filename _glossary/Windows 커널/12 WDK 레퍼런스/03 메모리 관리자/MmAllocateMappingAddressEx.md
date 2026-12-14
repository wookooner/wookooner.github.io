---
title: "MmAllocateMappingAddressEx"
ko: "시스템 PTE 매핑 할당"
kind: function
summary: "MmAllocateMappingAddressEx 함수는 나중에 임의의 주소를 매핑하는 데 사용할 수 있는, 요청한 길이의 시스템 PTE 매핑을 할당한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[MmAllocateMappingAddress]]", "[[MmFreeMappingAddress]]", "[[MmMapLockedPagesWithReservedMapping]]", "[[MmUnmapReservedMapping]]", "[[ExAllocatePoolWithTag]]", "[[_POOL_HEADER]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmallocatemappingaddressex"
---

## 공식 설명

> The MmAllocateMappingAddressEx function allocates a system PTE mapping of the requested length that can be used later to map arbitrary addresses.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 최소 지원 | Windows 10, version 2004 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NumberOfBytes` | in | Supplies the maximum number of bytes the mapping can span. |  |
| `PoolTag` | in | Specifies a four-character tag used to identify the buffer. | [[ExAllocatePoolWithTag]], [[_POOL_HEADER]] |
| `Flags` | in | Specifies flags for this operation. |  |

## 반환값

MmAllocateMappingAddressEx returns a pointer to the beginning of the reserved memory buffer if the operation is successful; otherwise, it returns NULL.

## 출처

- Microsoft Learn: [MmAllocateMappingAddressEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmallocatemappingaddressex)
