---
title: "IoRegisterContainerNotification"
ko: "컨테이너 알림 등록"
kind: function
summary: "IoRegisterContainerNotification 루틴은 커널 모드 드라이버가 지정한 이벤트 클래스에 대한 알림을 받도록 등록한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IO_SESSION_NOTIFICATION_FUNCTION]]", "[[IO_SESSION_STATE_NOTIFICATION]]", "[[IoUnregisterContainerNotification]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioregistercontainernotification"
---

## 공식 설명

> The IoRegisterContainerNotification routine registers a kernel-mode driver to receive notifications about a specified class of events.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 7 and later versions of the Windows operating system. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NotificationClass` | in | Specifies the class of events for which the caller (driver) requests notifications. |  |
| `CallbackFunction` | in | A pointer to a callback function that is implemented by the caller (driver). | [[IO_SESSION_NOTIFICATION_FUNCTION]] |
| `NotificationInformation` | in, optional | A pointer to a caller-allocated buffer that contains the notification information structure for an event of the class specified by *NotificationClass*. | [[IO_SESSION_STATE_NOTIFICATION]] |
| `NotificationInformationLength` | in | The size, in bytes, of the notification information structure contained in the buffer that is pointed to by *NotificationInformation*. | [[IO_SESSION_STATE_NOTIFICATION]] |
| `CallbackRegistration` | out | A pointer to a location into which this routine writes the address of a container notification registration object. | [[IoUnregisterContainerNotification]] |

## 반환값

IoRegisterContainerNotification returns STATUS_SUCCESS if the call is successful.

## 출처

- Microsoft Learn: [IoRegisterContainerNotification](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioregistercontainernotification)
