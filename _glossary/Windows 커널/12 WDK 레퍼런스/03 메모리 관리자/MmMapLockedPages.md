---
title: "MmMapLockedPages"
ko: "잠긴 페이지 매핑(폐기)"
kind: function
summary: "MmMapLockedPages 루틴은 Windows 2000 이후 버전과 Windows Me에서는 더 이상 사용되지 않는다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[MmGetSystemAddressForMdlSafe]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmmaplockedpages"
---

## 공식 설명

> The MmMapLockedPages routine is obsolete for Windows 2000 and later versions of Windows, and for Windows Me.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Obsolete for Windows 2000 and later versions of Windows, and for Windows Me. This routine is supported only for WDM drivers that must run on Windows 98. Otherwise, use MmMapLockedPagesSpecifyCache. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `MemoryDescriptorList` | in | Pointer to an MDL that was updated by MmProbeAndLockPages. |  |
| `AccessMode` | in | Specifies the access mode in which to map the MDL, either KernelMode or UserMode. |  |

## 반환값

MmMapLockedPages returns the starting address of the mapped pages.

## 출처

- Microsoft Learn: [MmMapLockedPages](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmmaplockedpages)
