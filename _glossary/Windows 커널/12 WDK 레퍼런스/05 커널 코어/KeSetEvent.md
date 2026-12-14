---
title: "KeSetEvent"
ko: "이벤트를 신호 상태로 설정"
kind: function
summary: "KeSetEvent 루틴은 이벤트가 아직 signaled 상태가 아니면 이벤트 객체를 signaled 상태로 설정하고 이벤트 객체의 이전 상태를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeClearEvent]]", "[[KeInitializeEvent]]", "[[KeReadStateEvent]]", "[[KeResetEvent]]", "[[KeWaitForMultipleObjects]]", "[[KeWaitForSingleObject]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesetevent"
---

## 공식 설명

> The KeSetEvent routine sets an event object to a signaled state if the event was not already signaled, and returns the previous state of the event object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Event` | in, out | A pointer to an initialized event object for which the caller provides the storage. |  |
| `Increment` | in | Specifies the priority increment to be applied if setting the event causes a wait to be satisfied. |  |
| `Wait` | in | Specifies whether the call to KeSetEvent is to be followed immediately by a call to one of the KeWait*Xxx* routines. | [[KeWaitForMultipleObjects]], [[KeWaitForSingleObject]] |

## 반환값

If the previous state of the event object was signaled, a nonzero value is returned.

## 출처

- Microsoft Learn: [KeSetEvent](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesetevent)
