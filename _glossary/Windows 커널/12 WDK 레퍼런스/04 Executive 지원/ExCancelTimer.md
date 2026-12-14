---
title: "ExCancelTimer"
ko: "타이머 취소"
kind: function
summary: "ExCancelTimer 루틴은 이전에 ExSetTimer 루틴을 호출하여 설정한 타이머를 취소한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-excanceltimer"
---

## 공식 설명

> The ExCancelTimer routine cancels a timer that was set by a previous call to the ExSetTimer routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | Ntoskrnl.lib |
| 최소 지원 | Available starting with Windows 8.1. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Timer` | in, out | A pointer to an EX_TIMER structure. |  |
| `Parameters` | in, optional | Drivers must set this parameter to NULL. |  |

## 반환값

This routine returns TRUE if the timer was canceled.

## 출처

- Microsoft Learn: [ExCancelTimer](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-excanceltimer)
