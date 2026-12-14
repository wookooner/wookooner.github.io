---
title: "IoReportTargetDeviceChangeAsynchronous"
ko: "대상 장치 변경 비동기 보고"
kind: function
summary: "IoReportTargetDeviceChangeAsynchronous 루틴은 장치에서 사용자 지정 이벤트가 발생했음을 PnP 관리자에게 알린다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IoReportTargetDeviceChange]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioreporttargetdevicechangeasynchronous"
---

## 공식 설명

> The IoReportTargetDeviceChangeAsynchronous routine notifies the PnP manager that a custom event has occurred on a device.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PhysicalDeviceObject` | in | Pointer to the PDO of the device being reported. |  |
| `NotificationStructure` | in | Pointer to a caller-supplied TARGET_DEVICE_CUSTOM_NOTIFICATION structure describing the custom event. |  |
| `Callback` | in, optional | Optionally points to a caller-supplied routine that the PnP manager calls after it finishes notifying drivers that registered for this custom event. |  |
| `Context` | in, out | Optionally points to a caller-supplied context structure that the PnP manager passes to the *Callback* routine. |  |

## 반환값

| Return code | Description | |---|---| | STATUS_INVALID_DEVICE_REQUEST | The caller specified a system PnP event, such as GUID_TARGET_DEVICE_QUERY_REMOVE.

## 출처

- Microsoft Learn: [IoReportTargetDeviceChangeAsynchronous](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioreporttargetdevicechangeasynchronous)
