---
title: "IoGetDeviceInterfaces"
ko: "장치 인터페이스 목록 조회"
kind: function
summary: "IoGetDeviceInterfaces 루틴은 특정 장치 인터페이스 클래스(예: 시스템에서 HID 인터페이스를 지원하는 모든 장치)의 장치 인터페이스 인스턴스 목록을 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdeviceinterfaces"
---

## 공식 설명

> The IoGetDeviceInterfaces routine returns a list of device interface instances of a particular device interface class (such as all devices on the system that support a HID interface).

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `InterfaceClassGuid` | in | Pointer to a class GUID specifying the device interface class. |  |
| `PhysicalDeviceObject` | in, optional | Pointer to an optional PDO that narrows the search to only the device interface instances of the device represented by the PDO. |  |
| `Flags` | in | Specifies flags that modify the search for device interfaces. |  |
| `SymbolicLinkList` | out | A pointer to a wide character pointer to which the routine, if successful, writes the base address of a buffer that contains a list of Unicode strings. |  |

## 반환값

IoGetDeviceInterfaces returns STATUS_SUCCESS if the call was successful.

## 출처

- Microsoft Learn: [IoGetDeviceInterfaces](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdeviceinterfaces)
