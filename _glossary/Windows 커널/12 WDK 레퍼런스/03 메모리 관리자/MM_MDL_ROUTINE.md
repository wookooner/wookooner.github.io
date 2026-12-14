---
title: "MM_MDL_ROUTINE"
ko: "MDL 매핑 후 콜백"
kind: function
summary: "MmMapMdl 함수를 호출하여 메모리 디스크립터 리스트(MDL)가 매핑된 후 호출되는 드라이버 제공 콜백 루틴이다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-mm_mdl_routine"
---

## 공식 설명

> A driver-supplied callback routine that is invoked after a memory descriptor list (MDL) is mapped by calling the MmMapMdl function.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <=DISPATCH_LEVEL |
| 최소 지원 | Windows 10, version 1709 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverContext` | in, optional | A pointer to a driver-defined context. |  |
| `MappedVa` | in | A pointer to a buffer that contains the system virtual address of the mapping. |  |

## 출처

- Microsoft Learn: [MM_MDL_ROUTINE](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-mm_mdl_routine)
