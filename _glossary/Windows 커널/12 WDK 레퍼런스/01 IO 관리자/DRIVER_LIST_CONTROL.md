---
title: "DRIVER_LIST_CONTROL"
ko: "DMA 산재/수집 시작"
kind: function
summary: "AdapterListControl 루틴은 DMA(직접 메모리 액세스) scatter/gather 작업을 시작한다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[I/O Manager]]"
related: ["[[IoGetDmaAdapter]]", "[[DEVICE_OBJECT]]", "[[DRIVER_ADD_DEVICE]]", "[[IRP]]", "[[DRIVER_STARTIO]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-driver_list_control"
---

## 공식 설명

> The AdapterListControl routine starts a direct memory access (DMA) scatter/gather operation.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Called at DISPATCH_LEVEL. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Caller-supplied pointer to a DEVICE_OBJECT structure. | [[DEVICE_OBJECT]], [[DRIVER_ADD_DEVICE]] |
| `Irp` | in | Caller-supplied pointer to an IRP structure that describes the I/O operation, if the driver has a StartIo routine. | [[IRP]], [[DRIVER_STARTIO]] |
| `ScatterGather` | in | Caller-supplied pointer to a SCATTER_GATHER_LIST structure describing scatter/gather regions. |  |
| `Context` | in | Caller-supplied pointer to driver-defined context information, specified in a previous call to AllocateAdapterChannel. |  |

## 출처

- Microsoft Learn: [DRIVER_LIST_CONTROL](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-driver_list_control)
