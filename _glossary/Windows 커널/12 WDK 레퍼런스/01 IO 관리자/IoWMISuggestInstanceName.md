---
title: "IoWMISuggestInstanceName"
ko: "WMI 기본 인스턴스 이름 요청"
kind: function
summary: "IoWMISuggestInstanceName 루틴은 드라이버가 장치의 WMI 인스턴스 이름을 만드는 데 사용할 수 있는 기본 이름을 WMI가 제안하도록 요청하는 데 사용된다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmisuggestinstancename"
---

## 공식 설명

> The IoWMISuggestInstanceName routine is used to request that WMI suggest a base name which a driver can use to build WMI instance names for the device.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PhysicalDeviceObject` | in, optional | If supplied, points to the driver's physical device object. |  |
| `SymbolicLinkName` | in, optional | If supplied, points to the symbolic link name returned from IoRegisterDeviceInterface. |  |
| `CombineNames` | in | If TRUE then the suggested names returned will combine the PhysicalDeviceObject and SymbolicLinkName information. |  |
| `SuggestedInstanceName` | out | A pointer to a buffer which upon successful completion will contain a UNICODE_STRING which contains the suggested instance name. |  |

## 반환값

IoWMISuggestInstanceName returns a status code from the following list: Return code Description STATUS_SUCCESS Indicates that WMI was able to successfully complete this function.

## 출처

- Microsoft Learn: [IoWMISuggestInstanceName](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmisuggestinstancename)
