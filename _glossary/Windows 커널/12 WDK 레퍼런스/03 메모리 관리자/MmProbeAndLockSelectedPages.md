---
title: "MmProbeAndLockSelectedPages"
ko: "선택 페이지 검사 및 잠금"
kind: function
summary: "MmProbeAndLockSelectedPages 루틴은 선택한 가상 메모리 페이지를 검사하고, 상주시키며, 메모리에 잠근다."
defined_in: "wdm.h"
decl: wdm
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmprobeandlockselectedpages"
---

## 공식 설명

> The MmProbeAndLockSelectedPages routine probes the selected virtual memory pages, makes them resident, and locks them in memory.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `MemoryDescriptorList` | in, out | A pointer to a memory descriptor list (MDL) that specifies a virtual memory buffer. |  |
| `SegmentArray` | in | A pointer to an array of buffer segments that contain the virtual memory pages. |  |
| `AccessMode` | in | Specifies the access mode in which to probe the arguments, either KernelMode or UserMode. |  |
| `Operation` | in | Specifies the type of operation for which the caller wants the access rights probed and the pages locked. |  |

## 출처

- Microsoft Learn: [MmProbeAndLockSelectedPages](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmprobeandlockselectedpages)
