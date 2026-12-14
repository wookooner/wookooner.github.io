---
title: "IoRegisterDeviceInterface"
ko: "장치 인터페이스 등록"
kind: function
summary: "IoRegisterDeviceInterface 루틴은 아직 등록되지 않은 경우 장치 인터페이스 클래스를 등록하고, 드라이버가 이후 애플리케이션이나 다른 시스템 구성 요소가 사용하도록 활성화할 수 있는 인터페이스 클래스의 새 인스턴스를 만든다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioregisterdeviceinterface"
---

## 공식 설명

> The IoRegisterDeviceInterface routine registers a device interface class, if it has not been previously registered, and creates a new instance of the interface class, which a driver can subsequently enable for use by applications or other system components.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PhysicalDeviceObject` | in | A pointer to the PDO for the device. |  |
| `InterfaceClassGuid` | in | A pointer to the class GUID that identifies the functionality (the device interface class) being registered. |  |
| `ReferenceString` | in, optional | Optionally points to a UNICODE_STRING. |  |
| `SymbolicLinkName` | out | A pointer to a Unicode string structure allocated by the caller. |  |

## 반환값

IoRegisterDeviceInterface returns STATUS_SUCCESS if the call was successful.

## 출처

- Microsoft Learn: [IoRegisterDeviceInterface](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioregisterdeviceinterface)
