---
title: "ZwSetInformationThread"
ko: "스레드 우선순위 설정"
kind: function
summary: "ZwSetInformationThread 루틴은 스레드의 우선순위를 설정한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Process Manager]]"
related: ["[[KeSetBasePriorityThread]]", "[[KeSetPriorityThread]]", "[[PsCreateSystemThread]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwsetinformationthread"
---

## 공식 설명

> The ZwSetInformationThread routine sets the priority of a thread.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ThreadHandle` | in | Handle to the thread object. | [[PsCreateSystemThread]] |
| `ThreadInformationClass` | in | One of the system-defined values in the THREADINFOCLASS enumeration (see ntddk.h), ThreadPriority, ThreadBasePriority, ThreadPagePriority, or ThreadPowerThrottlingState. |  |
| `ThreadInformation` | in | Pointer to a variable that specifies the information to set. |  |
| `ThreadInformationLength` | in | The size, in bytes, of ThreadInformation. |  |

## 반환값

ZwSetInformationThread returns STATUS_SUCCESS on success, or the appropriate NTSTATUS error code on failure.

## 출처

- Microsoft Learn: [ZwSetInformationThread](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwsetinformationthread)
