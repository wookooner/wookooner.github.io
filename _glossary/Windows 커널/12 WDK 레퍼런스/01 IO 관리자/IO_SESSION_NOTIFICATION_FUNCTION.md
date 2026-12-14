---
title: "IO_SESSION_NOTIFICATION_FUNCTION"
ko: "세션 알림 콜백"
kind: function
summary: "IO_SESSION_NOTIFICATION_FUNCTION 함수 형식은 드라이버가 관심 있는 사용자 세션의 상태 변경 알림을 받는 콜백 루틴을 정의한다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[I/O Manager]]"
related: ["[[IO_SESSION_CONNECT_INFO]]", "[[IO_SESSION_STATE_NOTIFICATION]]", "[[IoGetContainerInformation]]", "[[IoRegisterContainerNotification]]", "[[CONTEXT]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-io_session_notification_function"
---

## 공식 설명

> The IO_SESSION_NOTIFICATION_FUNCTION function type defines a callback routine through which a driver receives notifications of changes in the state of user sessions that the driver is interested in.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Called at IRQL <= APC_LEVEL. |
| 최소 지원 | Supported in Windows 7 and later versions of the Windows operating system. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SessionObject` | in | Pointer to an opaque, system object that contains information about the user session. | [[IoGetContainerInformation]] |
| `IoObject` | in | Pointer to an I/O object owned by the driver. | [[IoRegisterContainerNotification]], [[IO_SESSION_STATE_NOTIFICATION]] |
| `Event` | in | An IO_SESSION_EVENT enumeration constant that indicates which session event caused the notification callback. |  |
| `Context` | in | The context value that the driver previously supplied to the IoRegisterContainerNotification routine when the driver registered to receive notifications of session events. | [[IoRegisterContainerNotification]], [[IO_SESSION_STATE_NOTIFICATION]], [[CONTEXT]] |
| `NotificationPayload` | in | Pointer to a payload buffer that contains an IO_SESSION_CONNECT_INFO structure. | [[IO_SESSION_CONNECT_INFO]] |
| `PayloadLength` | in | The size, in bytes, of the buffer pointed to by *NotificationPayload*. |  |

## 반환값

If the routine succeeds, it must return STATUS_SUCCESS.

## 출처

- Microsoft Learn: [IO_SESSION_NOTIFICATION_FUNCTION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-io_session_notification_function)
