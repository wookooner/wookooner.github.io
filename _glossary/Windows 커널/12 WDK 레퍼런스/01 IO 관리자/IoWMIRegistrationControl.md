---
title: "IoWMIRegistrationControl"
ko: "WMI 데이터 공급자 등록/해제"
kind: function
summary: "IoWMIRegistrationControl 루틴은 호출자를 지정한 장치 객체의 WMI 데이터 공급자로 등록하거나 등록 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiregistrationcontrol"
---

## 공식 설명

> The IoWMIRegistrationControl routine registers or unregisters the caller as a WMI data provider for a specified device object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | A pointer to a device object. |  |
| `Action` | in | The action that WMI should take. |  |

## 반환값

IoWMIRegistrationControl returns a status code from the following list: Return code Description STATUS_SUCCESS Indicates that WMI completed the action requested without error.

## 출처

- Microsoft Learn: [IoWMIRegistrationControl](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiregistrationcontrol)
