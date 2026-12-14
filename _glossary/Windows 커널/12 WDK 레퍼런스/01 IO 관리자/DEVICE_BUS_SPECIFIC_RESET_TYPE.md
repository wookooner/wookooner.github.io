---
title: "DEVICE_BUS_SPECIFIC_RESET_TYPE"
ko: "버스별 장치 재설정 유형"
kind: struct
summary: "DEVICE_BUS_SPECIFIC_RESET_TYPE 공용체를 정의한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-device_bus_specific_reset_type"
---

## 공식 설명

> Defines the DEVICE_BUS_SPECIFIC_RESET_TYPE union.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[DEVICE_BUS_SPECIFIC_RESET_TYPE.Pci|Pci]] — Pci 구조체
- [[DEVICE_BUS_SPECIFIC_RESET_TYPE.Pci.FunctionLevelDeviceReset|Pci.FunctionLevelDeviceReset]] — FunctionLevelDeviceReset 멤버
- [[DEVICE_BUS_SPECIFIC_RESET_TYPE.Pci.PlatformLevelDeviceReset|Pci.PlatformLevelDeviceReset]] — PlatformLevelDeviceReset 멤버
- [[DEVICE_BUS_SPECIFIC_RESET_TYPE.Pci.SecondaryBusReset|Pci.SecondaryBusReset]] — SecondaryBusReset 멤버
- [[DEVICE_BUS_SPECIFIC_RESET_TYPE.Pci.PowerControllerReset|Pci.PowerControllerReset]] — PowerControllerReset 멤버
- [[DEVICE_BUS_SPECIFIC_RESET_TYPE.Pci.Reserved|Pci.Reserved]] — 향후 사용 예약
- [[DEVICE_BUS_SPECIFIC_RESET_TYPE.Acpi|Acpi]] — Acpi 구조체
- [[DEVICE_BUS_SPECIFIC_RESET_TYPE.Acpi.FunctionLevelDeviceReset|Acpi.FunctionLevelDeviceReset]] — FunctionLevelDeviceReset 멤버
- [[DEVICE_BUS_SPECIFIC_RESET_TYPE.Acpi.PlatformLevelDeviceReset|Acpi.PlatformLevelDeviceReset]] — PlatformLevelDeviceReset 멤버
- [[DEVICE_BUS_SPECIFIC_RESET_TYPE.Acpi.Reserved|Acpi.Reserved]] — 향후 사용 예약
- [[DEVICE_BUS_SPECIFIC_RESET_TYPE.AsULONGLONG|AsULONGLONG]] — AsULONGLONG 멤버

## 출처

- Microsoft Learn: [DEVICE_BUS_SPECIFIC_RESET_TYPE](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-device_bus_specific_reset_type)
