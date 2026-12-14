---
title: "DRIVER_DISPATCH"
ko: "IRP 디스패치 루틴"
kind: function
summary: "이 콜백 루틴은 다양한 IRP를 처리한다. 함수 코드 목록은 Remarks를 참조한다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[I/O Manager]]"
related: ["[[IRP]]", "[[IO_STACK_LOCATION]]", "[[IoGetCurrentIrpStackLocation]]", "[[IoValidateDeviceIoControlAccess]]", "[[IoRegisterShutdownNotification]]", "[[IoRegisterLastChanceShutdownNotification]]", "[[DEVICE_OBJECT]]", "[[DRIVER_ADD_DEVICE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-driver_dispatch"
---

## 공식 설명

> The callback routine services various IRPs. For a list of function codes, see Remarks.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Called at PASSIVE_LEVEL (see Remarks section). |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in, out | Caller-supplied pointer to a DEVICE_OBJECT structure. | [[DEVICE_OBJECT]], [[DRIVER_ADD_DEVICE]] |
| `Irp` | in, out | Caller-supplied pointer to an IRP structure that describes the requested I/O operation. | [[IRP]] |

## 반환값

If the routine succeeds, it must return STATUS_SUCCESS.

## 출처

- Microsoft Learn: [DRIVER_DISPATCH](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-driver_dispatch)
