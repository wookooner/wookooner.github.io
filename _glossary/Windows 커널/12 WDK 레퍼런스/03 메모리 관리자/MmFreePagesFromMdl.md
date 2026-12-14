---
title: "MmFreePagesFromMdl"
ko: "MDL이 설명하는 페이지 해제"
kind: function
summary: "MmFreePagesFromMdl 루틴은 MmAllocatePagesForMdl 루틴이 만든 MDL이 설명하는 모든 물리 페이지를 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmfreepagesfrommdl"
---

## 공식 설명

> The MmFreePagesFromMdl routine frees all the physical pages that are described by an MDL that was created by the MmAllocatePagesForMdl routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `MemoryDescriptorList` | in | Pointer to an MDL that was created by MmAllocatePagesForMdl. |  |

## 출처

- Microsoft Learn: [MmFreePagesFromMdl](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmfreepagesfrommdl)
