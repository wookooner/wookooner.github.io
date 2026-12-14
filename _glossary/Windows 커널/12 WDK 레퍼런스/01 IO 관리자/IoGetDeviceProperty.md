---
title: "IoGetDeviceProperty"
ko: "장치 속성 조회"
kind: function
summary: "IoGetDeviceProperty 루틴은 구성 정보와 PDO 이름 같은 장치에 대한 정보를 가져온다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[ExAllocatePoolWithTag]]", "[[IO_RESOURCE_REQUIREMENTS_LIST]]", "[[DEVICE_REGISTRY_PROPERTY]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdeviceproperty"
---

## 공식 설명

> The IoGetDeviceProperty routine retrieves information about a device such as configuration information and the name of its PDO.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Pointer to the physical device object (PDO) for the device being queried. |  |
| `DeviceProperty` | in | A DEVICE_REGISTRY_PROPERTY-typed enumerator that identifies the device property to be retrieved. | [[DEVICE_REGISTRY_PROPERTY]] |
| `BufferLength` | in | Specifies the size, in bytes, of the caller-supplied *PropertyBuffer*. |  |
| `PropertyBuffer` | out, optional | Pointer to a caller-supplied buffer to receive the property information. |  |
| `ResultLength` | out | Pointer to a ULONG to receive the size of the property information returned at *PropertyBuffer*. |  |

## 반환값

IoGetDeviceProperty returns STATUS_SUCCESS if the call was successful.

## 출처

- Microsoft Learn: [IoGetDeviceProperty](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdeviceproperty)
