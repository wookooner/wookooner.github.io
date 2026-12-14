---
title: "IO_NOTIFICATION_EVENT_CATEGORY.EventCategoryTargetDeviceChange"
ko: "대상 장치 변경"
kind: constant
summary: "이 범주의 PnP 이벤트에는 장치 제거와 관련된 이벤트가 포함되며, 장치의 드라이버가 query-remove IRP(GUID_TARGET_DEVICE_QUERY_REMOVE)를 받거나, remove IRP를 완료(GUID_TARGET_DEVICE_REMOVE_COMPLETE)하거나, cancel-remove IRP(GUID_TARGET_DEVICE_REMOVE_CANCELLED)를 받은 경우이다."
defined_in: "IO_NOTIFICATION_EVENT_CATEGORY의 값 (wdm.h)"
related: ["[[IO_NOTIFICATION_EVENT_CATEGORY]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ne-wdm-io_notification_event_category"
---

## 공식 설명

> PnP events in this category include events related to removing a device: the device's drivers received a query-remove IRP (GUID_TARGET_DEVICE_QUERY_REMOVE), the drivers completed a remove IRP (GUID_TARGET_DEVICE_REMOVE_COMPLETE), or the drivers received a cancel-remove IRP (GUID_TARGET_DEVICE_REMOVE_CANCELLED).

- 소속: [[IO_NOTIFICATION_EVENT_CATEGORY]] (`wdm.h`)

## 출처

- Microsoft Learn: [IO_NOTIFICATION_EVENT_CATEGORY](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ne-wdm-io_notification_event_category)
