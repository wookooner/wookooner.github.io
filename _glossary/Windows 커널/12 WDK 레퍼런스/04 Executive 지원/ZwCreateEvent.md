---
title: "ZwCreateEvent"
ko: "이벤트 객체 생성"
kind: function
summary: "ZwCreateEvent 루틴은 이벤트 객체를 만들고, 이벤트의 초기 상태를 지정한 값으로 설정하며, 지정한 원하는 액세스로 해당 객체의 핸들을 연다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Executive Support]]"
related: ["[[IoCreateNotificationEvent]]", "[[IoCreateSynchronizationEvent]]", "[[KeClearEvent]]", "[[KeResetEvent]]", "[[KeSetEvent]]", "[[KeWaitForSingleObject]]", "[[ZwClose]]", "[[ZwSetEvent]]", "[[ZwWaitForSingleObject]]", "[[ACCESS_MASK]]", "[[보안 설명자]]", "[[OBJECT_ATTRIBUTES]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwcreateevent"
---

## 공식 설명

> The ZwCreateEvent routine creates an event object, sets the initial state of the event to the specified value, and opens a handle to the object with the specified desired access.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `EventHandle` | out | A pointer to a variable that will receive the event object handle. |  |
| `DesiredAccess` | in | The ACCESS_MASK value that represents the desired types of access for the event object. | [[ACCESS_MASK]] |
| `ObjectAttributes` | in, optional | A pointer to the object attributes structure supplied by the caller to be used for the specified object. | [[보안 설명자]], [[OBJECT_ATTRIBUTES]] |
| `EventType` | in | The type of the event, which can be SynchronizationEvent or a NotificationEvent. |  |
| `InitialState` | in | The initial state of the event object. |  |

## 반환값

ZwCreateEvent returns STATUS_SUCCESS or an appropriate error status.

## 출처

- Microsoft Learn: [ZwCreateEvent](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwcreateevent)
