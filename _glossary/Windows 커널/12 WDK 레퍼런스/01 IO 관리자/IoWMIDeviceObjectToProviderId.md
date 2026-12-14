---
title: "IoWMIDeviceObjectToProviderId"
ko: "장치 객체의 WMI 공급자 ID"
kind: function
summary: "IoWMIDeviceObjectToProviderId 루틴은 지정한 장치 객체를 해당하는 WMI 공급자 ID로 변환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmideviceobjecttoproviderid"
---

## 공식 설명

> The IoWMIDeviceObjectToProviderId routine translates the specified device object into the corresponding WMI Provider ID.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Pointer to a device object. |  |

## 반환값

IoWMIDeviceObjectToProviderId returns the WMI Provider ID associated with the specified device object.

## 출처

- Microsoft Learn: [IoWMIDeviceObjectToProviderId](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmideviceobjecttoproviderid)
