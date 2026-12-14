---
title: "ExRegisterCallback"
ko: "콜백 루틴 등록"
kind: function
summary: "ExRegisterCallback 루틴은 지정한 콜백 루틴을 지정한 콜백 객체에 등록한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExCreateCallback]]", "[[ExNotifyCallback]]", "[[ExUnregisterCallback]]", "[[KE_PROCESSOR_CHANGE_NOTIFY_CONTEXT]]", "[[KeRegisterProcessorChangeCallback]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exregistercallback"
---

## 공식 설명

> The ExRegisterCallback routine registers a given callback routine with a given callback object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CallbackObject` | in, out | A pointer to a callback object obtained from the ExCreateCallback routine. | [[ExCreateCallback]] |
| `CallbackFunction` | in | A pointer to a driver-implemented callback routine, which must be nonpageable. |  |
| `CallbackContext` | in, optional | A pointer to a caller-defined structure of data items to be passed as the context parameter of the callback routine each time it is called. |  |

## 반환값

ExRegisterCallback returns a pointer to a callback registration handle that should be treated as opaque and reserved for system use.

## 출처

- Microsoft Learn: [ExRegisterCallback](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exregistercallback)
