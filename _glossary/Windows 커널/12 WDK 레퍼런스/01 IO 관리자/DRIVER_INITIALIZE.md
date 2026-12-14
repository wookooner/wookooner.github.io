---
title: "DRIVER_INITIALIZE"
ko: "DriverEntry 루틴"
kind: function
summary: "DriverEntry는 드라이버가 로드된 후 처음 호출되는 루틴이며 드라이버를 초기화하는 역할을 한다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[I/O Manager]]"
related: ["[[DRIVER_OBJECT]]", "[[DriverEntry]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-driver_initialize"
---

## 공식 설명

> DriverEntry is the first routine called after a driver is loaded, and is responsible for initializing the driver.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Called at PASSIVE_LEVEL. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverObject` | in | A pointer to the driver's DRIVER_OBJECT structure. | [[DRIVER_OBJECT]] |
| `RegistryPath` | in | A pointer to a counted Unicode string specifying the path to the driver's registry key. |  |

## 반환값

If the routine succeeds, it must return STATUS_SUCCESS.

## 출처

- Microsoft Learn: [DRIVER_INITIALIZE](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-driver_initialize)
