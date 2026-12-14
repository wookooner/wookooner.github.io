---
title: "IO_STACK_LOCATION.DeviceObject"
ko: "대상 장치 객체"
kind: field
summary: "이 드라이버가 IRP를 처리해야 하는 대상 물리, 논리 또는 가상 장치를 나타내는, 드라이버가 만든 DEVICE_OBJECT 구조체에 대한 포인터이다."
defined_in: "IO_STACK_LOCATION의 필드 (wdm.h)"
related: ["[[IO_STACK_LOCATION]]", "[[DEVICE_OBJECT]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_stack_location"
---

## 공식 설명

> A pointer to the driver-created DEVICE_OBJECT structure representing the target physical, logical, or virtual device for which this driver is to handle the IRP.

- 소속: [[IO_STACK_LOCATION]] (`wdm.h`)

## 출처

- Microsoft Learn: [IO_STACK_LOCATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_stack_location)
