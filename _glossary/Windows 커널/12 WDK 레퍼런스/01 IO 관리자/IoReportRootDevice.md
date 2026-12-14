---
title: "IoReportRootDevice"
ko: "루트 장치 보고"
kind: function
summary: "IoReportRootDevice 루틴은 PnP 버스 드라이버가 감지할 수 없는 장치를 PnP 관리자에 보고하며, 드라이버당 하나의 장치만 생성할 수 있다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
related: ["[[DRIVER_ADD_DEVICE]]", "[[IoReportDetectedDevice]]", "[[IoReportResourceForDetection]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioreportrootdevice"
---

## 공식 설명

> The IoReportRootDevice routine reports a device that cannot be detected by a PnP bus driver to the PnP Manager. IoReportRootDevice allows only one device per driver to be created.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 8 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverObject` | in | Pointer to the driver object of the driver that detected the device. |  |

## 반환값

IoReportRootDevice returns STATUS_SUCCESS on success, or the appropriate error code on failure.

## 출처

- Microsoft Learn: [IoReportRootDevice](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioreportrootdevice)
