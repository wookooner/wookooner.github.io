---
title: "DEVICE_QUERY_BUS_SPECIFIC_RESET_HANDLER"
ko: "버스별 리셋 질의 핸들러"
kind: function
summary: "DEVICE_QUERY_BUS_SPECIFIC_RESET_HANDLER 콜백 함수를 설명하는 항목이다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[I/O Manager]]"
related: ["[[PVOID]]", "[[DEVICE_BUS_SPECIFIC_RESET_INFO]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-device_query_bus_specific_reset_handler"
---

## 공식 설명

> This topic describes the DEVICE_QUERY_BUS_SPECIFIC_RESET_HANDLER callback function.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Windows 11, version 22H2 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `InterfaceContext` | in | Defines the PVOID parameter *InterfaceContext*. | [[PVOID]] |
| `ResetInfoCount` | out | Defines the PULONG parameter *ResetInfoCount*. |  |
| `ResetInfoSupported` | out | Defines the PDEVICE_BUS_SPECIFIC_RESET_INFO parameter *ResetInfoCount*. | [[DEVICE_BUS_SPECIFIC_RESET_INFO]] |

## 반환값

NTSTATUS

## 출처

- Microsoft Learn: [DEVICE_QUERY_BUS_SPECIFIC_RESET_HANDLER](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-device_query_bus_specific_reset_handler)
