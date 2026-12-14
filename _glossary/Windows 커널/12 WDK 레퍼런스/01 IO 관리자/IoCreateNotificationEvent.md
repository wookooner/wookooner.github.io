---
title: "IoCreateNotificationEvent"
ko: "알림 이벤트 생성"
kind: function
summary: "IoCreateNotificationEvent 루틴은 하나 이상의 실행 스레드에 이벤트가 발생했음을 알리는 데 사용하는 이름 있는 알림 이벤트를 만들거나 연다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[KeClearEvent]]", "[[KeResetEvent]]", "[[KeWaitForSingleObject]]", "[[ZwClose]]", "[[ObReferenceObjectByHandle]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iocreatenotificationevent"
---

## 공식 설명

> The IoCreateNotificationEvent routine creates or opens a named notification event used to notify one or more threads of execution that an event has occurred.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `EventName` | in | Pointer to a buffer containing a null-terminated Unicode string that names the event. |  |
| `EventHandle` | out | Pointer to a location in which to return a kernel handle for the event object. |  |

## 반환값

IoCreateNotificationEvent returns a pointer to the created or opened event object or NULL if the event object could not be created or opened.

## 출처

- Microsoft Learn: [IoCreateNotificationEvent](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iocreatenotificationevent)
