---
title: "IoCreateSynchronizationEvent"
ko: "동기화 이벤트 생성"
kind: function
summary: "IoCreateSynchronizationEvent 루틴은 서로 관련 없는 두 드라이버 간의 하드웨어 접근을 직렬화하는 데 사용하는 이름 있는 동기화 이벤트를 만들거나 연다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iocreatesynchronizationevent"
---

## 공식 설명

> The IoCreateSynchronizationEvent routine creates or opens a named synchronization event for use in serialization of access to hardware between two otherwise unrelated drivers.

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
| `EventHandle` | out | Pointer to a location in which to return a handle for the event object. |  |

## 반환값

IoCreateSynchronizationEvent returns a pointer to the created or opened event object or NULL if the event object could not be created or opened.

## 출처

- Microsoft Learn: [IoCreateSynchronizationEvent](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iocreatesynchronizationevent)
