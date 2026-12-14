---
title: "IO_SESSION_STATE_NOTIFICATION"
ko: "세션 상태 알림"
kind: struct
aliases: ["IO_SESSION_STATE_ALL_EVENTS", "IO_SESSION_STATE_CONNECT_EVENT", "IO_SESSION_STATE_CREATION_EVENT", "IO_SESSION_STATE_DISCONNECT_EVENT", "IO_SESSION_STATE_LOGOFF_EVENT", "IO_SESSION_STATE_LOGON_EVENT", "IO_SESSION_STATE_TERMINATION_EVENT", "IO_SESSION_STATE_VALID_EVENT_MASK"]
summary: "IO_SESSION_STATE_NOTIFICATION 구조체는 커널 모드 드라이버가 세션 이벤트 알림을 받도록 등록할 때 IoRegisterContainerNotification 루틴에 제공하는 정보를 담는다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_session_state_notification"
---

## 공식 설명

> The IO_SESSION_STATE_NOTIFICATION structure contains information that a kernel-mode driver supplies to the IoRegisterContainerNotification routine when the driver registers to receive notifications of session events.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Supported in Windows 7 and later versions of the Windows operating system. |

## 필드

- [[IO_SESSION_STATE_NOTIFICATION.Size|Size]] — 구조체 크기
- [[IO_SESSION_STATE_NOTIFICATION.Flags|Flags]] — 플래그
- [[IO_SESSION_STATE_NOTIFICATION.IoObject|IoObject]] — I/O 객체
- [[IO_SESSION_STATE_NOTIFICATION.EventMask|EventMask]] — 이벤트 마스크
- [[IO_SESSION_STATE_NOTIFICATION.Context|Context]] — 컨텍스트 버퍼

## 출처

- Microsoft Learn: [IO_SESSION_STATE_NOTIFICATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_session_state_notification)
