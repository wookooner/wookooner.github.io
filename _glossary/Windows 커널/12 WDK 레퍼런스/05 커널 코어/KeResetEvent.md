---
title: "KeResetEvent"
ko: "이벤트를 비신호 상태로 리셋"
kind: function
summary: "KeResetEvent 루틴은 지정한 이벤트 객체를 not-signaled 상태로 리셋하고 해당 이벤트 객체의 이전 상태를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keresetevent"
---

## 공식 설명

> The KeResetEvent routine resets a specified event object to a not-signaled state and returns the previous state of that event object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Event` | in, out | A pointer to an initialized dispatcher object of type event for which the caller provides the storage. |  |

## 반환값

KeResetEvent returns a value that indicates the previous state of the specified Event, which is nonzero for a signaled state.

## 출처

- Microsoft Learn: [KeResetEvent](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keresetevent)
