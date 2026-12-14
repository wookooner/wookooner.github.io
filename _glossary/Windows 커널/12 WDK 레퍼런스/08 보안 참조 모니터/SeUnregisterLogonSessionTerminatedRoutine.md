---
title: "SeUnregisterLogonSessionTerminatedRoutine"
ko: "로그온 세션 종료 콜백 해제"
kind: function
summary: "SeUnregisterLogonSessionTerminatedRoutine 루틴은 이전에 SeRegisterLogonSessionTerminatedRoutine 호출로 등록된 콜백 루틴의 등록을 해제한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seunregisterlogonsessionterminatedroutine"
---

## 공식 설명

> The SeUnregisterLogonSessionTerminatedRoutine routine unregisters a callback routine that was registered by an earlier call to SeRegisterLogonSessionTerminatedRoutine.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CallbackRoutine` | in | Address of routine that was originally passed in to SeRegisterLogonSessionTerminatedRoutine. |  |

## 반환값

SeUnregisterLogonSessionTerminatedRoutine can return one of the following: Return code Description STATUS_SUCCESS The callback routine was successfully removed.

## 출처

- Microsoft Learn: [SeUnregisterLogonSessionTerminatedRoutine](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seunregisterlogonsessionterminatedroutine)
