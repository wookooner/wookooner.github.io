---
title: "IoGetDeviceInterfacePropertyData"
ko: "장치 인터페이스 속성 조회"
kind: function
summary: "IoGetDeviceInterfacePropertyData 루틴은 장치 인터페이스 속성의 현재 값을 가져온다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IoSetDeviceInterfacePropertyData]]", "[[IoGetDeviceInterfaces]]", "[[IoGetDeviceInterfaceAlias]]", "[[IoRegisterDeviceInterface]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdeviceinterfacepropertydata"
---

## 공식 설명

> The IoGetDeviceInterfacePropertyData routine retrieves the current value of a device interface property.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 8 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SymbolicLinkName` | in | A pointer to a string that identifies the device interface instance. | [[IoGetDeviceInterfaces]], [[IoGetDeviceInterfaceAlias]], [[IoRegisterDeviceInterface]] |
| `PropertyKey` | in | A pointer to a DEVPROPKEY) structure that contains the device interface property key. |  |
| `Lcid` | in | Specifies a locale identifier. |  |
| `Flags` |  |  |  |
| `Size` | in | Specifies the size, in bytes, of the buffer that *Data* points to. |  |
| `Data` | out | A pointer to a caller-allocated buffer into which the routine writes the device interface property data. |  |
| `RequiredSize` | out | A pointer to a ULONG variable into which IoGetDeviceInterfacePropertyData writes the required size of the property data. |  |
| `Type` | out | A pointer to a DEVPROPTYPE) variable. |  |

## 반환값

IoGetDeviceInterfacePropertyData returns STATUS_SUCCESS if it is successful.

## 출처

- Microsoft Learn: [IoGetDeviceInterfacePropertyData](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdeviceinterfacepropertydata)
