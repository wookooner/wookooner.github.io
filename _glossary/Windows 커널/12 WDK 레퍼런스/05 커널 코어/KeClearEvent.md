---
title: "KeClearEvent"
ko: "이벤트를 비신호 상태로 설정"
kind: function
summary: "KeClearEvent 루틴은 이벤트를 not-signaled 상태로 설정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keclearevent"
---

## 공식 설명

> The KeClearEvent routine sets an event to a not-signaled state.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Event` | in, out | Pointer to an initialized dispatcher object of type event for which the caller supplies the storage. |  |

## 출처

- Microsoft Learn: [KeClearEvent](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keclearevent)
