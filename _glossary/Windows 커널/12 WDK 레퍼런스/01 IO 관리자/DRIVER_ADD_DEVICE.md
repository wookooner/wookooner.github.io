---
title: "DRIVER_ADD_DEVICE"
ko: "AddDevice 루틴"
kind: function
summary: "AddDevice 루틴은 Plug and Play(PnP) 관리자가 열거한 장치에 대해 기능 장치 객체(FDO) 또는 필터 장치 객체(filter DO)를 생성하는 역할을 한다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[I/O Manager]]"
related: ["[[IoCreateDevice]]", "[[IoAttachDeviceToDeviceStack]]", "[[DRIVER_OBJECT]]", "[[DEVICE_OBJECT]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-driver_add_device"
---

## 공식 설명

> The AddDevice routine is responsible for creating functional device objects (FDO) or filter device objects (filter DO) for devices enumerated by the Plug and Play (PnP) manager.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Called at PASSIVE_LEVEL (see Remarks section). |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverObject` | in | Caller-supplied pointer to a DRIVER_OBJECT structure. | [[DRIVER_OBJECT]] |
| `PhysicalDeviceObject` | in | Caller-supplied pointer to a DEVICE_OBJECT structure representing a physical device object (PDO) created by a lower-level driver. | [[DEVICE_OBJECT]] |

## 반환값

If the routine succeeds, it must return STATUS_SUCCESS.

## 출처

- Microsoft Learn: [DRIVER_ADD_DEVICE](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-driver_add_device)
