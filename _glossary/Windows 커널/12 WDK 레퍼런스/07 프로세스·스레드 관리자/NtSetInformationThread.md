---
title: "NtSetInformationThread"
ko: "스레드 우선순위 설정"
kind: function
summary: "ZwSetInformationThread 루틴이 스레드의 우선순위를 설정하는 방법을 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Process Manager]]"
related: ["[[KeSetBasePriorityThread]]", "[[KeSetPriorityThread]]", "[[PsCreateSystemThread]]", "[[ZwSetInformationThread]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntsetinformationthread"
---

## 공식 설명

> Learn how the ZwSetInformationThread routine sets the priority of a thread.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ThreadHandle` | in | Handle to the thread object. | [[PsCreateSystemThread]] |
| `ThreadInformationClass` | in | One of the system-defined values in the THREADINFOCLASS enumeration (see ntddk.h), ThreadPriority, ThreadBasePriority, ThreadPagePriority, or ThreadPowerThrottlingState. |  |
| `ThreadInformation` | in | Pointer to a variable that specifies the information to set. |  |
| `ThreadInformationLength` | in | The size, in bytes, of ThreadInformation. |  |

## 반환값

NtSetInformationThread returns STATUS_SUCCESS on success, or the appropriate NTSTATUS error code on failure.

## 출처

- Microsoft Learn: [NtSetInformationThread](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntsetinformationthread)
