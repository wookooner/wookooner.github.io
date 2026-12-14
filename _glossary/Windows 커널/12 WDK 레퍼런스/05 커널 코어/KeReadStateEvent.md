---
title: "KeReadStateEvent"
ko: "이벤트 상태 읽기"
kind: function
summary: "KeReadStateEvent 루틴은 이벤트 객체의 현재 상태(signaled 또는 not-signaled)를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kereadstateevent"
---

## 공식 설명

> The KeReadStateEvent routine returns the current state, signaled or not-signaled, of an event object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Event` | in | A pointer to an initialized event object for which the caller provides the storage. |  |

## 반환값

If the event object is currently set to a signaled state, a nonzero value is returned.

## 출처

- Microsoft Learn: [KeReadStateEvent](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kereadstateevent)
