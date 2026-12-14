---
title: "IO_TIMER_ROUTINE"
ko: "IoTimer 루틴"
kind: function
summary: "IoTimer 루틴은 등록된 경우 초당 한 번 호출되는 DPC이다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[I/O Manager]]"
related: ["[[IoInitializeTimer]]", "[[IoStartTimer]]", "[[IoStopTimer]]", "[[DEVICE_OBJECT]]", "[[DRIVER_ADD_DEVICE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-io_timer_routine"
---

## 공식 설명

> The IoTimer routine is a DPC that, if registered, is called once per second.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Called at DISPATCH_LEVEL (see Remarks section). |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Caller-supplied pointer to a DEVICE_OBJECT structure. | [[DEVICE_OBJECT]], [[DRIVER_ADD_DEVICE]] |
| `Context` | in, optional | Caller-supplied pointer to driver-defined context information, specified in a previous call to IoInitializeTimer. | [[IoInitializeTimer]] |

## 출처

- Microsoft Learn: [IO_TIMER_ROUTINE](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-io_timer_routine)
