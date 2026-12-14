---
title: "IoWMIDeviceObjectToInstanceName"
ko: "장치 객체의 WMI 인스턴스 이름"
kind: function
summary: "IoWMIDeviceObjectToInstanceName 루틴은 장치 객체로 지정한 드라이버가 구현한 WMI 클래스 인스턴스의 인스턴스 이름을 결정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmideviceobjecttoinstancename"
---

## 공식 설명

> The IoWMIDeviceObjectToInstanceName routine determines the instance name for the WMI class instance implemented by the driver that is specified by a device object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows XP and later versions of the Windows operating system. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DataBlockObject` | in | Pointer to a WMI data block object. |  |
| `DeviceObject` | in | Specifies a device object. |  |
| `InstanceName` | out | Pointer to the UNICODE_STRING structure that the routine uses to return the instance name. |  |

## 반환값

The routine returns an NTSTATUS code.

## 출처

- Microsoft Learn: [IoWMIDeviceObjectToInstanceName](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmideviceobjecttoinstancename)
