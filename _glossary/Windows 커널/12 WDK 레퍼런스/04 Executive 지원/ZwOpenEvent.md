---
title: "ZwOpenEvent"
ko: "이벤트 객체 핸들 열기"
kind: function
summary: "ZwOpenEvent 루틴은 지정한 원하는 액세스로 기존의 명명된 이벤트 객체에 대한 핸들을 연다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
related: ["[[IoCreateNotificationEvent]]", "[[IoCreateSynchronizationEvent]]", "[[KeClearEvent]]", "[[KeResetEvent]]", "[[KeSetEvent]]", "[[KeWaitForSingleObject]]", "[[ZwClose]]", "[[ZwCreateEvent]]", "[[ZwSetEvent]]", "[[ZwWaitForSingleObject]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwopenevent"
---

## 공식 설명

> The ZwOpenEvent routine opens a handle to an existing named event object with the specified desired access.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `EventHandle` | out | A pointer to a variable that will receive the event object handle. |  |
| `DesiredAccess` | in | The ACCESS_MASK value that represents the desired types of access for the event object. |  |
| `ObjectAttributes` | in | A pointer to the object attributes structure that the caller supplied to be used for the specified object. |  |

## 반환값

ZwOpenEvent returns STATUS_SUCCESS or an appropriate error status.

## 출처

- Microsoft Learn: [ZwOpenEvent](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwopenevent)
