---
title: "DEVICE_OBJECT.CurrentIrp"
ko: "현재 IRP"
kind: field
summary: "드라이버 객체에 진입점이 설정된 StartIo 루틴이 있고 드라이버가 현재 IRP를 처리 중인 경우 현재 IRP에 대한 포인터이다."
defined_in: "DEVICE_OBJECT의 필드 (wdm.h)"
related: ["[[DEVICE_OBJECT]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_object"
---

## 공식 설명

> A pointer to the current IRP if the driver has a StartIo routine whose entry point was set in the driver object and if the driver is currently processing IRP(s).

- 소속: [[DEVICE_OBJECT]] (`wdm.h`)

## 출처

- Microsoft Learn: [DEVICE_OBJECT](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_object)
