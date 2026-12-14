---
title: "PsSetCreateProcessNotifyRoutineEx2"
ko: "프로세스 생성 알림 루틴 등록(Ex2)"
kind: function
summary: "PsSetCreateProcessNotifyRoutineEx2 루틴은 프로세스가 생성되거나 삭제될 때 호출자에게 알리는 콜백 루틴을 등록하거나 제거한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreateprocessnotifyroutineex2"
---

## 공식 설명

> The PsSetCreateProcessNotifyRoutineEx2 routine registers or removes a callback routine that notifies the caller when a process is created or deleted.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 10, version 1703 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NotifyType` | in | A PSCREATEPROCESSNOTIFYTYPE-type value that indicates the type of process notification. |  |
| `NotifyInformation` | in | The address of the notification information for the specified type of process notification. |  |
| `Remove` | in | A Boolean value that specifies whether PsSetCreateProcessNotifyRoutineEx2 will add or remove a specified routine from the list of callback routines. |  |

## 반환값

PsSetCreateProcessNotifyRoutineEx2 returns one of the following NTSTATUS values: Return code Description STATUS_SUCCESS The specified routine is now registered with the operating system.

## 출처

- Microsoft Learn: [PsSetCreateProcessNotifyRoutineEx2](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreateprocessnotifyroutineex2)
