---
title: "IO_DPC_ROUTINE"
ko: "DpcForIsr 루틴"
kind: function
summary: "DpcForIsr 루틴은 InterruptService 루틴이 반환된 후 I/O 작업의 서비스를 마무리한다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[I/O Manager]]"
related: ["[[IoInitializeDpcRequest]]", "[[KDEFERRED_ROUTINE]]", "[[KSERVICE_ROUTINE]]", "[[IoRequestDpc]]", "[[IoStartNextPacket]]", "[[IoStartNextPacketByKey]]", "[[DRIVER_STARTIO]]", "[[IoCompleteRequest]]", "[[DEVICE_OBJECT]]", "[[DRIVER_ADD_DEVICE]]", "[[IRP]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-io_dpc_routine"
---

## 공식 설명

> The DpcForIsr routine finishes the servicing of an I/O operation, after an InterruptService routine returns.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Called at DISPATCH_LEVEL. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Dpc` | in | Caller-supplied pointer to a KDPC structure, which represents the DPC object that is associated with this *DpcForIsr* routine. |  |
| `DeviceObject` | in | Caller-supplied pointer to a DEVICE_OBJECT structure. | [[DEVICE_OBJECT]], [[DRIVER_ADD_DEVICE]] |
| `Irp` | in, out | Caller-supplied pointer to an IRP structure that describes the I/O operation. | [[IRP]] |
| `Context` | in, optional | Caller-supplied pointer to driver-defined context information, specified in a previous call to IoRequestDpc. | [[IoRequestDpc]] |

## 출처

- Microsoft Learn: [IO_DPC_ROUTINE](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-io_dpc_routine)
