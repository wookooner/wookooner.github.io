---
title: "MmGetMdlVirtualAddress"
ko: "MDL 가상 주소 반환"
kind: function
summary: "MmGetMdlVirtualAddress에 대해 알아본다."
defined_in: "wdm.h"
decl: wdm
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmgetmdlvirtualaddress"
---

## 공식 설명

> Learn more about: MmGetMdlVirtualAddress

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks) |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Mdl` | in | Pointer to an MDL that describes the buffer for which to return the initial virtual address. |  |

## 반환값

MmGetMdlVirtualAddress returns the base virtual address of the buffer described by the MDL.

## 출처

- Microsoft Learn: [MmGetMdlVirtualAddress](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmgetmdlvirtualaddress)
