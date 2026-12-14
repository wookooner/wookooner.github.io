---
title: "KeRegisterNmiCallback"
ko: "NMI 콜백 등록"
kind: function
summary: "KeRegisterNmiCallback 루틴은 NMI(nonmaskable interrupt)가 발생할 때마다 호출될 루틴을 등록한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeDeregisterNmiCallback]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keregisternmicallback"
---

## 공식 설명

> The KeRegisterNmiCallback routine registers a routine to be called whenever a nonmaskable interrupt (NMI) occurs.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CallbackRoutine` | in | Pointer to a function of the form: cpp BOOLEAN XxxNmiCallback( IN PVOID Context, IN BOOLEAN Handled ); |  |
| `Context` | in, optional | Specifies the value to be passed as the *Context* parameter of *XxxNmiCallback* when it is called. |  |

## 반환값

On success, KeRegisterNmiCallback returns an opaque pointer that the caller passes to KeDeregisterNmiCallback to deregister the callback.

## 출처

- Microsoft Learn: [KeRegisterNmiCallback](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keregisternmicallback)
