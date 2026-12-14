---
title: "MmGetSystemAddressForMdl"
ko: "MDL 시스템 주소 반환(폐기)"
kind: function
summary: "MmGetSystemAddressForMdl 루틴은 더 이상 사용되지 않으며, 대신 MmGetSystemAddressForMdlSafe를 사용해야 한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[MmBuildMdlForNonPagedPool]]", "[[MmGetSystemAddressForMdlSafe]]", "[[MmProbeAndLockPages]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmgetsystemaddressformdl"
---

## 공식 설명

> The MmGetSystemAddressForMdl routine is obsolete. Use MmGetSystemAddressForMdlSafe instead.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 최소 지원 | Obsolete. Use MmGetSystemAddressForMdlSafe instead. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `MDL` | in | Pointer to a buffer whose corresponding base virtual address is to be mapped. |  |

## 출처

- Microsoft Learn: [MmGetSystemAddressForMdl](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmgetsystemaddressformdl)
