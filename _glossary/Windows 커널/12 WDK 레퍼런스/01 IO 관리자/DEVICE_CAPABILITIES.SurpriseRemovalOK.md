---
title: "DEVICE_CAPABILITIES.SurpriseRemovalOK"
ko: "예기치 않은 제거 허용"
kind: field
summary: "Windows가 IRP_MN_QUERY_REMOVE_DEVICE를 보내기 전에 장치가 제거되는 경우를 장치의 기능 드라이버가 처리할 수 있는지 여부를 지정한다."
defined_in: "DEVICE_CAPABILITIES의 필드 (wdm.h)"
related: ["[[DEVICE_CAPABILITIES]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_capabilities"
---

## 공식 설명

> Specifies whether the function driver for the device can handle the case where the device is removed before Windows can send IRP_MN_QUERY_REMOVE_DEVICE to it.

- 소속: [[DEVICE_CAPABILITIES]] (`wdm.h`)

## 출처

- Microsoft Learn: [DEVICE_CAPABILITIES](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_capabilities)
