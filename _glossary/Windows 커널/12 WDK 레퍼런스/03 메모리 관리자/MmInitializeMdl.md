---
title: "MmInitializeMdl"
ko: "MDL 초기화"
kind: function
summary: "MmInitializeMdl에 대해 알아본다."
defined_in: "wdm.h"
decl: wdm
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mminitializemdl"
---

## 공식 설명

> Learn more about: MmInitializeMdl

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `MemoryDescriptorList` | in | A pointer to the buffer to initialize as an MDL. |  |
| `BaseVa` | in | A pointer to the base virtual address of a buffer. |  |
| `Length` | in | Specifies the length, in bytes, of the buffer to be described by the MDL. |  |

## 출처

- Microsoft Learn: [MmInitializeMdl](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mminitializemdl)
