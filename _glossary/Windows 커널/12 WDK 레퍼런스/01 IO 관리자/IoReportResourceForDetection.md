---
title: "IoReportResourceForDetection"
ko: "감지용 리소스 요청"
kind: function
summary: "IoReportResourceForDetection 루틴은 구성 레지스트리에서 레거시 장치의 하드웨어 리소스를 요청(점유)한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioreportresourcefordetection"
---

## 공식 설명

> The IoReportResourceForDetection routine claims hardware resources in the configuration registry for a legacy device.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverObject` | in | Pointer to the driver object that was input to the driver's DriverEntry routine. |  |
| `DriverList` | in, optional | Optionally points to a caller-supplied buffer that contains the driver's resource list, if the driver claims the same resources for all its devices. |  |
| `DriverListSize` | in, optional | Specifies the size in bytes of an optional *DriverList*. |  |
| `DeviceObject` | in, optional | Optionally points to the device object representing device for which the driver is attempting to claim resources. |  |
| `DeviceList` | in, optional | Optionally points to a caller-supplied buffer containing the device's resource list. |  |
| `DeviceListSize` | in, optional | Specifies the size in bytes of an optional *DeviceList*. |  |
| `ConflictDetected` | out | Pointer to a caller-supplied Boolean value that is set to TRUE on return if the resources are not available. |  |

## 반환값

IoReportResourceForDetection returns STATUS_SUCCESS if the resources are claimed.

## 출처

- Microsoft Learn: [IoReportResourceForDetection](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioreportresourcefordetection)
