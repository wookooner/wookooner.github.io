---
title: "DRIVER_CANCEL"
ko: "Cancel 루틴"
kind: function
summary: "Cancel 루틴은 I/O 작업을 취소한다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[I/O Manager]]"
related: ["[[IoCancelIrp]]", "[[DRIVER_STARTIO]]", "[[IoStartPacket]]", "[[IoSetCancelRoutine]]", "[[IoCompleteRequest]]", "[[DEVICE_OBJECT]]", "[[DRIVER_ADD_DEVICE]]", "[[IRP]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-driver_cancel"
---

## 공식 설명

> The Cancel routine cancels an I/O operation.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Called at DISPATCH_LEVEL (see Remarks section). |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in, out | Caller-supplied pointer to a DEVICE_OBJECT structure. | [[DEVICE_OBJECT]], [[DRIVER_ADD_DEVICE]] |
| `Irp` | in, out | Caller-supplied pointer to an IRP structure that describes the I/O operation to be canceled. | [[IRP]] |

## 출처

- Microsoft Learn: [DRIVER_CANCEL](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-driver_cancel)
