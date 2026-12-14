---
title: "MmGetMdlPfnArray"
ko: "MDL 물리 페이지 번호 배열 반환"
kind: function
summary: "MmGetMdlPfnArray 매크로는 MDL(memory descriptor list)과 연결된 물리 페이지 번호 배열의 시작에 대한 포인터를 반환한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[MmProbeAndLockPages]]", "[[MmBuildMdlForNonPagedPool]]", "[[MmAllocatePagesForMdlEx]]", "[[MmAllocatePagesForMdl]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmgetmdlpfnarray"
---

## 공식 설명

> The MmGetMdlPfnArray macro returns a pointer to the beginning of the array of physical page numbers that are associated with a memory descriptor list (MDL).

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Mdl` |  |  |  |

## 반환값

MmGetMdlPfnArray returns a pointer to the beginning of the array of physical page numbers that are associated with the MDL.

## 출처

- Microsoft Learn: [MmGetMdlPfnArray](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmgetmdlpfnarray)
