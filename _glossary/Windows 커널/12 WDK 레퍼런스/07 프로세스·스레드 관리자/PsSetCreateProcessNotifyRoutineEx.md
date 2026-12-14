---
title: "PsSetCreateProcessNotifyRoutineEx"
ko: "프로세스 생성·종료 콜백 등록"
kind: function
summary: "프로세스가 생성되거나 종료될 때 호출자에게 알리는 콜백 루틴을 등록하거나 제거한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Process Manager]]"
related: ["[[PCREATE_PROCESS_NOTIFY_ROUTINE_EX]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreateprocessnotifyroutineex"
---

## 공식 설명

> The PsSetCreateProcessNotifyRoutineEx routine registers or removes a callback routine that notifies the caller when a process is created or exits.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows Vista with SP1 and Windows Server 2008. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NotifyRoutine` | in | A pointer to the PCREATE_PROCESS_NOTIFY_ROUTINE_EX routine to register or remove. |  |
| `Remove` | in | A Boolean value that specifies whether PsSetCreateProcessNotifyRoutineEx will add or remove a specified routine from the list of callback routines. |  |

## 반환값

PsSetCreateProcessNotifyRoutineEx returns one of the following NTSTATUS values: Return code Description STATUS_SUCCESS The specified routine is now registered with the operating system.

## 출처

- Microsoft Learn: [PsSetCreateProcessNotifyRoutineEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreateprocessnotifyroutineex)
