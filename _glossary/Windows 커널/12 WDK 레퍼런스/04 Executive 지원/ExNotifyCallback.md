---
title: "ExNotifyCallback"
ko: "콜백 알림 호출"
kind: function
summary: "ExNotifyCallback 루틴은 지정한 객체에 등록된 모든 콜백 루틴이 호출되도록 한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exnotifycallback"
---

## 공식 설명

> The ExNotifyCallback routine causes all callback routines registered for the given object to be called.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CallbackObject` | in | A pointer to the callback object for which all registered callback routines will be called. |  |
| `Argument1` | in, optional | Specifies the parameter that is passed as Argument1 of the callback routine. |  |
| `Argument2` | in, optional | Specifies the parameter that is passed as Argument2 of the callback routine. |  |

## 출처

- Microsoft Learn: [ExNotifyCallback](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exnotifycallback)
