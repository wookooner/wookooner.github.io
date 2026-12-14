---
title: "ZwSetEvent"
ko: "이벤트 신호 상태 설정"
kind: function
summary: "ZwSetEvent 루틴은 이벤트 객체를 Signaled 상태로 설정하고 가능한 한 많은 대기를 충족시키려 시도한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwsetevent"
---

## 공식 설명

> The ZwSetEvent routine sets an event object to a Signaled state and attempts to satisfy as many waits as possible.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `EventHandle` | in | A handle to an event object. |  |
| `PreviousState` | out, optional | An optional pointer to a variable where the previous state of the event object is stored on output. |  |

## 반환값

ZwSetEvent returns STATUS_SUCCESS or an appropriate error status.

## 출처

- Microsoft Learn: [ZwSetEvent](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwsetevent)
