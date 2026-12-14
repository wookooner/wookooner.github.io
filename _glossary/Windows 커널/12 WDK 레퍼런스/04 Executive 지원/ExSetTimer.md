---
title: "ExSetTimer"
ko: "타이머 설정"
kind: function
summary: "ExSetTimer 루틴은 타이머 작업을 시작하고 지정한 만료 시각에 타이머가 만료되도록 설정한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exsettimer"
---

## 공식 설명

> The ExSetTimer routine starts a timer operation and sets the timer to expire at the specified due time.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | Ntoskrnl.lib |
| 최소 지원 | Available starting with Windows 8.1. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Timer` | in | A pointer to an EX_TIMER structure. |  |
| `DueTime` | in | The absolute or relative time at which the timer is to expire. |  |
| `Period` | in | An optional period for the timer in system time units (100-nanosecond intervals). |  |
| `Parameters` | in, optional | A pointer to an EXT_SET_PARAMETERS structure. |  |

## 반환값

This routine returns TRUE if it cancels a timer that was pending at the time that the routine was called.

## 출처

- Microsoft Learn: [ExSetTimer](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exsettimer)
