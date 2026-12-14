---
title: "SeRegisterLogonSessionTerminatedRoutine"
ko: "로그온 세션 종료 콜백 등록"
kind: function
summary: "SeRegisterLogonSessionTerminatedRoutine 루틴은 로그온 세션이 종료될 때 호출될 콜백 루틴을 등록한다. 로그온 세션은 해당 세션을 참조하는 마지막 토큰이 삭제될 때 종료된다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seregisterlogonsessionterminatedroutine"
---

## 공식 설명

> The SeRegisterLogonSessionTerminatedRoutine routine registers a callback routine to be called when a logon session terminates. A logon session terminates when the last token referencing the logon session is deleted.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CallbackRoutine` | in | Address of routine to call when a logon session terminates. |  |

## 반환값

SeRegisterLogonSessionTerminatedRoutine can return one of the following: Return code Description STATUS_SUCCESS The callback routine was successfully registered.

## 출처

- Microsoft Learn: [SeRegisterLogonSessionTerminatedRoutine](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seregisterlogonsessionterminatedroutine)
