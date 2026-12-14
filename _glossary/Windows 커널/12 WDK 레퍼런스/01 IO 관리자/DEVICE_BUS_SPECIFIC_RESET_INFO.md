---
title: "DEVICE_BUS_SPECIFIC_RESET_INFO"
ko: "버스별 장치 재설정 정보"
kind: struct
summary: "DEVICE_BUS_SPECIFIC_RESET_INFO 구조체를 정의한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-device_bus_specific_reset_info"
---

## 공식 설명

> Defines the DEVICE_BUS_SPECIFIC_RESET_INFO structure.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[DEVICE_BUS_SPECIFIC_RESET_INFO.BusTypeGuid|BusTypeGuid]] — 버스 유형 GUID
- [[DEVICE_BUS_SPECIFIC_RESET_INFO.ResetTypeSupported|ResetTypeSupported]]

## 출처

- Microsoft Learn: [DEVICE_BUS_SPECIFIC_RESET_INFO](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-device_bus_specific_reset_info)
