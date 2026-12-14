---
title: "MmMapMdl"
ko: "MDL 페이지를 시스템 VA에 매핑"
kind: function
summary: "이 함수는 MDL(memory descriptor list)이 설명하는 물리 페이지를 시스템 가상 주소 공간에 매핑한다."
defined_in: "wdm.h · NtosKrnl.exe (kernel mode)"
decl: wdm
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmmapmdl"
---

## 공식 설명

> This function maps physical pages described by a memory descriptor list (MDL) into the system virtual address space.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode) |
| 최소 지원 | Windows 10, version 1709 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `MemoryDescriptorList` | in | A pointer to a valid MDL. |  |
| `Protection` | in | A bitwise of flags that indicates the protection to set for the pages. |  |
| `DriverRoutine` | in | A pointer to a driver-supplied callback routine (MM_MDL_ROUTINE) that is invoked after the MDL is mapped. |  |
| `DriverContext` | in | A pointer to a driver-defined context. |  |

## 반환값

If the callback function pointed to by DriverRoutine was invoked, this function returns STATUS_SUCCESS.

## 출처

- Microsoft Learn: [MmMapMdl](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmmapmdl)
