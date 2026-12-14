---
title: "IoReportTargetDeviceChange"
ko: "대상 장치 변경 보고"
kind: function
summary: "IoReportTargetDeviceChange 루틴은 장치에서 사용자 지정 이벤트가 발생했음을 PnP 관리자에게 알린다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioreporttargetdevicechange"
---

## 공식 설명

> The IoReportTargetDeviceChange routine notifies the PnP manager that a custom event has occurred on a device.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PhysicalDeviceObject` | in | Pointer to the PDO of the device being reported. |  |
| `NotificationStructure` | in | Pointer to a caller-supplied TARGET_DEVICE_CUSTOM_NOTIFICATION structure describing the custom event. |  |

## 반환값

IoReportTargetDeviceChange returns STATUS_SUCCESS or an appropriate error status.

## 출처

- Microsoft Learn: [IoReportTargetDeviceChange](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioreporttargetdevicechange)
