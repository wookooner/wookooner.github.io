---
title: "KeRegisterBoundCallback"
ko: "바운드 예외 콜백 등록"
kind: function
summary: "KeRegisterBoundCallback 루틴은 사용자 모드 bound 예외가 발생할 때마다 호출될 루틴을 등록한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keregisterboundcallback"
---

## 공식 설명

> The KeRegisterBoundCallback routine registers a routine to be called whenever a user-mode bound exception occurs.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 10. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CallbackRoutine` | in | Pointer to a BoundCallback function. |  |

## 반환값

On success, KeRegisterBoundCallback returns an opaque pointer that the caller passes to KeDeregisterBoundCallback to deregister the callback.

## 출처

- Microsoft Learn: [KeRegisterBoundCallback](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keregisterboundcallback)
