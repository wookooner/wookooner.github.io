---
title: "IoWMIWriteEvent"
ko: "WMI 이벤트 전달"
kind: function
summary: "IoWMIWriteEvent 루틴은 지정한 이벤트를 알림을 위해 사용자 모드 WMI 구성 요소에 전달한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiwriteevent"
---

## 공식 설명

> The IoWMIWriteEvent routine delivers a given event to the user-mode WMI components for notification.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `WnodeEventItem` | in, out | Pointer to a WNODE_EVENT_ITEM structure to be delivered to the user-mode WMI components that requested notification of the event. |  |

## 반환값

IoWMIWriteEvent returns a status code from the following list: Return code Description STATUS_SUCCESS Indicates that WMI has successfully queued the event for delivery to the user-mode WMI components.

## 출처

- Microsoft Learn: [IoWMIWriteEvent](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiwriteevent)
