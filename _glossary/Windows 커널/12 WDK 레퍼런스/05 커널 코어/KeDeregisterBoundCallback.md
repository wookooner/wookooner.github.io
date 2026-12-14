---
title: "KeDeregisterBoundCallback"
ko: "바운드 예외 콜백 등록 해제"
kind: function
summary: "KeDeregisterBoundCallback 루틴은 KeRegisterBoundCallback으로 등록한 사용자 모드 bound 예외 콜백의 등록을 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kederegisterboundcallback"
---

## 공식 설명

> The KeDeregisterBoundCallback routine deregisters a user-mode bound exception callback registered by KeRegisterBoundCallback.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 10. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Handle` | in | Specifies the value returned by KeRegisterBoundCallback when the callback was registered. |  |

## 반환값

The KeDeregisterBoundCallback routine returns STATUS_SUCCESS if the callback is successfully removed.

## 출처

- Microsoft Learn: [KeDeregisterBoundCallback](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kederegisterboundcallback)
