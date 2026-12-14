---
title: "IO_NOTIFICATION_EVENT_CATEGORY"
ko: "I/O 알림 이벤트 범주"
kind: type
summary: "IO_NOTIFICATION_EVENT_CATEGORY 열거형에 대해 더 알아보는 항목이다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IoRegisterPlugPlayNotification]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ne-wdm-io_notification_event_category"
---

## 공식 설명

> Learn more about: IO_NOTIFICATION_EVENT_CATEGORY enumeration

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 값

- [[IO_NOTIFICATION_EVENT_CATEGORY.EventCategoryReserved|EventCategoryReserved]] — 시스템 예약
- [[IO_NOTIFICATION_EVENT_CATEGORY.EventCategoryHardwareProfileChange|EventCategoryHardwareProfileChange]] — 하드웨어 프로필 변경
- [[IO_NOTIFICATION_EVENT_CATEGORY.EventCategoryDeviceInterfaceChange|EventCategoryDeviceInterfaceChange]] — 장치 인터페이스 변경
- [[IO_NOTIFICATION_EVENT_CATEGORY.EventCategoryTargetDeviceChange|EventCategoryTargetDeviceChange]] — 대상 장치 변경
- [[IO_NOTIFICATION_EVENT_CATEGORY.EventCategoryKernelSoftRestart|EventCategoryKernelSoftRestart]] — 시스템 예약

## 출처

- Microsoft Learn: [IO_NOTIFICATION_EVENT_CATEGORY](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ne-wdm-io_notification_event_category)
