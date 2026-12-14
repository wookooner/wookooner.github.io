---
title: "DEVICE_RESET_HANDLER"
ko: "장치 리셋 핸들러"
kind: function
summary: "DeviceReset 루틴은 오작동하는 장치를 리셋하고 복구하는 데 사용된다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[I/O Manager]]"
related: ["[[CONTEXT]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-device_reset_handler"
---

## 공식 설명

> The DeviceReset routine is used to reset and recover a malfunctioning device.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Windows 10 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `InterfaceContext` | in | A pointer to interface-specific context information. | [[CONTEXT]] |
| `ResetType` | in | The type of reset being requested. |  |
| `Flags` | in | Set to 0. |  |
| `ResetParameters` | in, optional | If the caller is requesting a function-level device reset, this optional parameter can point to a FUNCTION_LEVEL_DEVICE_RESET_PARAMETERS structure that specifies a callback routine that is called when the reset is… |  |

## 반환값

This routine returns STATUS_SUCCESS if the requested operation succeeds.

## 출처

- Microsoft Learn: [DEVICE_RESET_HANDLER](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-device_reset_handler)
