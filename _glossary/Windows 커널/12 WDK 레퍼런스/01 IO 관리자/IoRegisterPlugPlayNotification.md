---
title: "IoRegisterPlugPlayNotification"
ko: "PnP 알림 등록"
kind: function
summary: "IoRegisterPlugPlayNotification 루틴은 지정한 범주의 PnP 이벤트가 발생할 때 호출될 Plug and Play(PnP) 알림 콜백 루틴을 등록한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[DEVICE_INTERFACE_CHANGE_NOTIFICATION]]", "[[IoUnregisterPlugPlayNotification]]", "[[IoUnregisterPlugPlayNotificationEx]]", "[[IO_NOTIFICATION_EVENT_CATEGORY]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioregisterplugplaynotification"
---

## 공식 설명

> The IoRegisterPlugPlayNotification routine registers a Plug and Play (PnP) notification callback routine to be called when a PnP event of the specified category occurs.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `EventCategory` | in | Specifies an enumeration value from IO_NOTIFICATION_EVENT_CATEGORY that indicates the category of PnP event for which the callback routine is being registered. | [[IO_NOTIFICATION_EVENT_CATEGORY]] |
| `EventCategoryFlags` | in | Flag bits that modify the registration operation. |  |
| `EventCategoryData` | in, optional | A pointer to further information about the events for which *CallbackRoutine* is being registered. |  |
| `DriverObject` | in | A pointer to the caller's driver object. |  |
| `CallbackRoutine` | in | A pointer to the PnP notification callback routine to be called when the specified PnP event occurs. | [[DEVICE_INTERFACE_CHANGE_NOTIFICATION]] |
| `Context` | in, optional | A pointer to a caller-allocated buffer containing context that the PnP manager passes to the callback routine. |  |
| `NotificationEntry` | out | A pointer to an opaque value returned by this call that identifies the registration. | [[IoUnregisterPlugPlayNotificationEx]] |

## 반환값

IoRegisterPlugPlayNotification returns STATUS_SUCCESS or an appropriate error status.

## 출처

- Microsoft Learn: [IoRegisterPlugPlayNotification](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioregisterplugplaynotification)
