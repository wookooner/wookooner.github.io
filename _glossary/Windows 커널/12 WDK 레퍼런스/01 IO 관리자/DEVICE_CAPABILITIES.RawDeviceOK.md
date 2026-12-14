---
title: "DEVICE_CAPABILITIES.RawDeviceOK"
ko: "원시 장치 허용"
kind: field
summary: "기능 드라이버가 없을 때(예: 통과 모드의 SCSI 장치) 하위 버스 드라이버가 장치를 구동할 수 있는지 여부를 지정한다."
defined_in: "DEVICE_CAPABILITIES의 필드 (wdm.h)"
related: ["[[DEVICE_CAPABILITIES]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_capabilities"
---

## 공식 설명

> Specifies whether the driver for the underlying bus can drive the device if there is no function driver (for example, SCSI devices in pass-through mode).

- 소속: [[DEVICE_CAPABILITIES]] (`wdm.h`)

## 출처

- Microsoft Learn: [DEVICE_CAPABILITIES](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_capabilities)
