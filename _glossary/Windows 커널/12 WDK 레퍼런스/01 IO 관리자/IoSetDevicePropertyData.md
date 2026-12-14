---
title: "IoSetDevicePropertyData"
ko: "장치 속성 데이터 설정"
kind: function
summary: "IoSetDevicePropertyData 루틴은 장치 속성의 현재 설정을 수정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetdevicepropertydata"
---

## 공식 설명

> The IoSetDevicePropertyData routine modifies the current setting for a device property.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows Vista. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Pdo` | in | A pointer to the physical device object (PDO) for the device that is being queried. |  |
| `PropertyKey` | in | A pointer to a DEVPROPKEY structure that specifies the device property key. |  |
| `Lcid` | in | A locale identifier. |  |
| `Flags` | in | Set this parameter to PLUGPLAY_PROPERTY_PERSISTENT if the property value set by this routine should persist across computer restarts. |  |
| `Type` | in | A DEVPROPTYPE value that specifies the type of the data that is provided in the Data buffer. |  |
| `Size` | in | The size, in bytes, of the buffer that Data points to. |  |
| `Data` | in, optional | A pointer to the device property data. |  |

## 반환값

IoSetDevicePropertyData returns STATUS_SUCCESS if the call was successful, or the appropriate NTSTATUS code on failure.

## 출처

- Microsoft Learn: [IoSetDevicePropertyData](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetdevicepropertydata)
