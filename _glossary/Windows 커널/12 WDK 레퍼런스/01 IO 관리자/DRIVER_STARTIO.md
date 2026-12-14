---
title: "DRIVER_STARTIO"
ko: "StartIo 루틴"
kind: function
summary: "StartIo 루틴은 IRP가 설명하는 I/O 작업을 시작한다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[I/O Manager]]"
related: ["[[IoSetStartIoAttributes]]", "[[DEVICE_OBJECT]]", "[[DRIVER_ADD_DEVICE]]", "[[IRP]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-driver_startio"
---

## 공식 설명

> The StartIo routine starts the I/O operation described by an IRP.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Called at DISPATCH_LEVEL. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in, out | Caller-supplied pointer to a DEVICE_OBJECT structure. | [[DEVICE_OBJECT]], [[DRIVER_ADD_DEVICE]] |
| `Irp` | in, out | Caller-supplied pointer to an IRP structure that describes the requested I/O operation. | [[IRP]] |

## 출처

- Microsoft Learn: [DRIVER_STARTIO](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-driver_startio)
