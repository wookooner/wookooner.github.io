---
title: "KePulseEvent"
ko: "이벤트 펄스 신호"
kind: function
summary: "KePulseEvent 루틴은 이벤트 객체를 원자적으로 신호 상태로 설정하고, 가능한 한 많은 대기를 충족시키려 시도한 다음, 이벤트 객체를 비신호 상태로 재설정한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[ntoskrnl.exe]]"
related: ["[[KeInitializeEvent]]", "[[KeReadStateEvent]]", "[[KeResetEvent]]", "[[KeSetEvent]]", "[[KeWaitForMultipleObjects]]", "[[KeWaitForSingleObject]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-kepulseevent"
---

## 공식 설명

> The KePulseEvent routine atomically sets an event object to a signaled state, attempts to satisfy as many waits as possible, and then resets the event object to a not-signaled state.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Event` | in, out | A pointer to a dispatcher object of type KEVENT. |  |
| `Increment` | in | Specifies a boost to apply to the priority of threads which are readied as a result of pulsing the event. |  |
| `Wait` | in | Specifies a Boolean value that signifies whether the call to KePulseEvent will be immediately followed by a call to one of the KeWait*Xxx* routines. | [[KeWaitForMultipleObjects]], [[KeWaitForSingleObject]] |

## 반환값

The previous signal state of the event object.

## 출처

- Microsoft Learn: [KePulseEvent](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-kepulseevent)
