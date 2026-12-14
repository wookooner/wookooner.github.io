---
title: "DRIVER_CONTROL"
ko: "DMA 전송 시작 루틴"
kind: function
summary: "이 루틴은 DMA 데이터 전송 또는 데이터 전송 작업을 시작한다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[I/O Manager]]"
related: ["[[IoGetDmaAdapter]]", "[[DRIVER_STARTIO]]", "[[IoCreateController]]", "[[IoAllocateController]]", "[[DEVICE_OBJECT]]", "[[IRP]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-driver_control"
---

## 공식 설명

> This routine starts a DMA data-transfer or a data transfer operation.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Called at DISPATCH_LEVEL. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Caller-supplied pointer to a DEVICE_OBJECT structure. | [[DEVICE_OBJECT]] |
| `Irp` | in, out | Caller-supplied pointer to an IRP structure. *Irp* is equal to the value of the CurrentIrp member of *DeviceObject* when the callback routine was registered. | [[IRP]] |
| `MapRegisterBase` | in | In the case of *AdapterControl*, this is a caller-supplied opaque value that represents the map registers that the system has assigned for this transfer operation. |  |
| `Context` | in | Caller-supplied pointer to driver-defined context information, specified in a previous call to AllocateAdapterChannel. |  |

## 반환값

The routine must return one of the values defined by the IO_ALLOCATION_ACTION enumeration.

## 출처

- Microsoft Learn: [DRIVER_CONTROL](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-driver_control)
