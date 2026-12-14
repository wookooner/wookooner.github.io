---
title: "ExDeleteTimer"
ko: "타이머 객체 삭제"
kind: function
summary: "ExDeleteTimer 루틴은 이전에 ExAllocateTimer 루틴으로 할당한 타이머 객체를 삭제한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exdeletetimer"
---

## 공식 설명

> The ExDeleteTimer routine deletes a timer object that was previously allocated by the ExAllocateTimer routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | See Remarks. |
| 라이브러리 | Ntoskrnl.lib |
| 최소 지원 | Available starting with Windows 8.1. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Timer` | in | A pointer to an EX_TIMER structure. |  |
| `Cancel` | in | Whether to cancel the timer if it is currently set. |  |
| `Wait` | in | Whether to wait for the timer to finish expiring if the timer has already started the process of expiring. |  |
| `Parameters` | in | A pointer to an EXT_DELETE_PARAMETERS structure. |  |

## 반환값

This routine returns TRUE if Cancel is TRUE and the timer was canceled.

## 출처

- Microsoft Learn: [ExDeleteTimer](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exdeletetimer)
