---
title: "IoOpenDeviceRegistryKey"
ko: "장치 레지스트리 키 열기"
kind: function
summary: "IoOpenDeviceRegistryKey 루틴은 특정 장치 인스턴스의 레지스트리 상태 위치에 대한 핸들을 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[ZwCreateKey]]", "[[ZwClose]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioopendeviceregistrykey"
---

## 공식 설명

> The IoOpenDeviceRegistryKey routine returns a handle to a registry state location for a particular device instance.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Pointer to the physical device object (PDO) of the device instance for which the registry state location is to be opened. |  |
| `DevInstKeyType` | in | Specifies flags indicating whether to open a device-specific hardware key or a driver-specific software key. |  |
| `DesiredAccess` | in | Specifies the ACCESS_MASK value that represents the access the caller needs to the key. | [[ZwCreateKey]] |
| `DeviceRegKey` | out | Pointer to a caller-allocated buffer that, on successful return, contains a handle to the requested registry state location. |  |

## 반환값

IoOpenDeviceRegistryKey returns STATUS_SUCCESS if the call was successful.

## 출처

- Microsoft Learn: [IoOpenDeviceRegistryKey](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioopendeviceregistrykey)
