---
title: "IoReportDetectedDevice"
ko: "감지된 비PnP 장치 보고"
kind: function
summary: "IoReportDetectedDevice 루틴은 비PnP 장치를 PnP 관리자에 보고한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioreportdetecteddevice"
---

## 공식 설명

> The IoReportDetectedDevice routine reports a non-PnP device to the PnP manager.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverObject` | in | Pointer to the driver object of the driver that detected the device. |  |
| `LegacyBusType` | in | Specifies the type of bus on which the device resides. |  |
| `BusNumber` | in | Specifies the bus number for the device. |  |
| `SlotNumber` | in | Specifies the logical slot number of the device. |  |
| `ResourceList` | in, optional | Pointer to the resource list the driver used to detect the device. |  |
| `ResourceRequirements` | in, optional | Optionally points to a resource requirements list for the detected device. |  |
| `ResourceAssigned` | in | Specifies whether the device's resources have already been reported to the PnP manager. |  |
| `DeviceObject` | in, out | Optionally points to a PDO for the detected device. |  |

## 반환값

IoReportDetectedDevice returns STATUS_SUCCESS on success, or the appropriate error code on failure.

## 출처

- Microsoft Learn: [IoReportDetectedDevice](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioreportdetecteddevice)
