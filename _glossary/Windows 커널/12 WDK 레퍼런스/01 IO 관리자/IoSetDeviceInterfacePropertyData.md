---
title: "IoSetDeviceInterfacePropertyData"
ko: "장치 인터페이스 속성 설정"
kind: function
summary: "IoSetDeviceInterfacePropertyData 루틴은 장치 인터페이스 속성의 현재 값을 수정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IoGetDeviceInterfacePropertyData]]", "[[IoGetDeviceInterfaces]]", "[[IoGetDeviceInterfaceAlias]]", "[[IoRegisterDeviceInterface]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetdeviceinterfacepropertydata"
---

## 공식 설명

> The IoSetDeviceInterfacePropertyData routine modifies the current value of a device interface property.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available for Windows 8 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SymbolicLinkName` | in | A pointer to a string that identifies the device interface instance. | [[IoGetDeviceInterfaces]], [[IoGetDeviceInterfaceAlias]], [[IoRegisterDeviceInterface]] |
| `PropertyKey` | in | A pointer to a DEVPROPKEY) structure that contains the device interface property key. |  |
| `Lcid` | in | Specifies a locale identifier. |  |
| `Flags` | in | Set this parameter to PLUGPLAY_PROPERTY_PERSISTENT if the property value set by this routine should persist across computer restarts. |  |
| `Type` | in | Set this parameter to the DEVPROPTYPE) value that specifies the type of the data that is supplied in the *Data* buffer. |  |
| `Size` | in | Specifies the size, in bytes, of the buffer that *Data* points to. |  |
| `Data` | in, optional | A pointer to the device interface property data. |  |

## 반환값

IoSetDeviceInterfacePropertyData returns STATUS_SUCCESS if the call was successful.

## 출처

- Microsoft Learn: [IoSetDeviceInterfacePropertyData](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetdeviceinterfacepropertydata)
