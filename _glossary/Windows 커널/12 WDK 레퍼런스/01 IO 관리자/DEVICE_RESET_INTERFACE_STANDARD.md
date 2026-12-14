---
title: "DEVICE_RESET_INTERFACE_STANDARD"
ko: "장치 재설정 표준 인터페이스"
kind: struct
summary: "DEVICE_RESET_INTERFACE_STANDARD 구조체는 함수 드라이버가 오작동하는 장치를 재설정하고 복구할 수 있게 하며, GUID_DEVICE_RESET_INTERFACE_STANDARD 인터페이스를 설명한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[DEVICE_RESET_HANDLER]]", "[[INTERFACE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_reset_interface_standard"
---

## 공식 설명

> The DEVICE_RESET_INTERFACE_STANDARD structure enables function drivers to reset and recover malfunctioning devices. This structure describes the GUID_DEVICE_RESET_INTERFACE_STANDARD interface.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Windows 10 |

## 필드

- [[DEVICE_RESET_INTERFACE_STANDARD.Size|Size]] — 구조체 크기
- [[DEVICE_RESET_INTERFACE_STANDARD.Version|Version]] — 인터페이스 버전
- [[DEVICE_RESET_INTERFACE_STANDARD.Context|Context]] — 인터페이스 컨텍스트
- [[DEVICE_RESET_INTERFACE_STANDARD.InterfaceReference|InterfaceReference]] — 인터페이스 참조 루틴
- [[DEVICE_RESET_INTERFACE_STANDARD.InterfaceDereference|InterfaceDereference]] — 인터페이스 참조 해제 루틴
- [[DEVICE_RESET_INTERFACE_STANDARD.DeviceReset|DeviceReset]] — DeviceReset 루틴
- [[DEVICE_RESET_INTERFACE_STANDARD.SupportedResetTypes|SupportedResetTypes]] — 지원 리셋 유형
- [[DEVICE_RESET_INTERFACE_STANDARD.Reserved|Reserved]] — 향후 사용 예약
- [[DEVICE_RESET_INTERFACE_STANDARD.QueryBusSpecificResetInfo|QueryBusSpecificResetInfo]] — 버스별 리셋 정보 조회
- [[DEVICE_RESET_INTERFACE_STANDARD.DeviceBusSpecificReset|DeviceBusSpecificReset]] — 버스별 장치 리셋
- [[DEVICE_RESET_INTERFACE_STANDARD.GetDeviceResetStatus|GetDeviceResetStatus]] — 장치 리셋 상태 조회

## 출처

- Microsoft Learn: [DEVICE_RESET_INTERFACE_STANDARD](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_reset_interface_standard)
