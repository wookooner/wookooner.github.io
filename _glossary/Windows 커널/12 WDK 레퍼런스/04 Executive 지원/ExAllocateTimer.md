---
title: "ExAllocateTimer"
ko: "타이머 객체 할당"
kind: function
summary: "ExAllocateTimer 루틴은 타이머 객체를 할당하고 초기화한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatetimer"
---

## 공식 설명

> The ExAllocateTimer routine allocates and initializes a timer object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | Ntoskrnl.lib |
| 최소 지원 | Available starting with Windows 8.1. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Callback` | in, optional | A pointer to a driver-implemented ExTimerCallback callback routine. |  |
| `CallbackContext` | in, optional | A context value for the callback routine pointed to by the Callback parameter. |  |
| `Attributes` | in | The timer attributes. |  |

## 반환값

This routine returns a pointer to an EX_TIMER structure, if the call is successful.

## 출처

- Microsoft Learn: [ExAllocateTimer](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatetimer)
