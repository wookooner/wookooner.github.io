---
title: "IoSetDeviceInterfaceState"
ko: "장치 인터페이스 상태 설정"
kind: function
summary: "IoSetDeviceInterfaceState 루틴은 이전에 등록한 장치 인터페이스 클래스의 인스턴스를 활성화하거나 비활성화한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetdeviceinterfacestate"
---

## 공식 설명

> The IoSetDeviceInterfaceState routine enables or disables an instance of a previously registered device interface class.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SymbolicLinkName` | in | Pointer to a string that identifies the device interface instance that is being enabled or disabled. |  |
| `Enable` | in | TRUE indicates that the device interface is being enabled. |  |

## 반환값

IoSetDeviceInterfaceState returns STATUS_SUCCESS if the call was successful.

## 출처

- Microsoft Learn: [IoSetDeviceInterfaceState](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetdeviceinterfacestate)
