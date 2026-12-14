---
title: "KeInitializeEvent"
ko: "이벤트 객체 초기화"
kind: function
summary: "KeInitializeEvent 루틴은 이벤트 객체를 synchronization(단일 대기자) 또는 notification 유형 이벤트로 초기화하고 signaled 또는 not-signaled 상태로 설정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeClearEvent]]", "[[KeReadStateEvent]]", "[[KeResetEvent]]", "[[KeSetEvent]]", "[[KeWaitForMultipleObjects]]", "[[KeWaitForSingleObject]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializeevent"
---

## 공식 설명

> The KeInitializeEvent routine initializes an event object as a synchronization (single waiter) or notification type event and sets it to a signaled or not-signaled state.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Event` | out | Pointer to an event object, for which the caller provides the storage. |  |
| `Type` | in | Specifies the event type, either NotificationEvent or SynchronizationEvent. |  |
| `State` | in | Specifies the initial state of the event. |  |

## 출처

- Microsoft Learn: [KeInitializeEvent](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializeevent)
