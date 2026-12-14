---
title: "DRIVER_OBJECT.DriverStartIo"
ko: "StartIo 진입점"
kind: field
summary: "드라이버가 초기화될 때 DriverEntry 루틴이 설정하는, 드라이버의 StartIo 루틴(있는 경우)의 진입점이다."
defined_in: "DRIVER_OBJECT의 필드 (wdm.h)"
related: ["[[DRIVER_OBJECT]]", "[[DRIVER_STARTIO]]", "[[DriverEntry]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_driver_object"
---

## 공식 설명

> The entry point for the driver's StartIo routine, if any, which is set by the DriverEntry routine when the driver initializes.

- 소속: [[DRIVER_OBJECT]] (`wdm.h`)

## 출처

- Microsoft Learn: [DRIVER_OBJECT](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_driver_object)
