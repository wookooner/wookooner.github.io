---
title: "SeMarkLogonSessionForTerminationNotification"
ko: "로그온 세션 종료 통지 표시"
kind: function
summary: "SeMarkLogonSessionForTerminationNotification 루틴은 로그온 세션이 종료될 때 호출자가 등록한 콜백 루틴이 호출되도록 로그온 세션에 표시한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-semarklogonsessionforterminationnotification"
---

## 공식 설명

> The SeMarkLogonSessionForTerminationNotification routine marks a logon session so that the caller's registered callback routine is called when the logon session terminates.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `LogonId` | in | Pointer to the logon ID of the logon session. |  |

## 반환값

Return code Description STATUS_SUCCESS The logon session was successfully marked.

## 출처

- Microsoft Learn: [SeMarkLogonSessionForTerminationNotification](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-semarklogonsessionforterminationnotification)
