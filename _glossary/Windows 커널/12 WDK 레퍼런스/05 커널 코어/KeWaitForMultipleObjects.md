---
title: "KeWaitForMultipleObjects"
ko: "여러 디스패처 객체 대기"
kind: function
summary: "KeWaitForMultipleObjects 루틴은 여러 디스패처 객체 중 일부 또는 전부가 signaled 상태로 설정되거나 (선택적으로) 대기가 시간 초과될 때까지 현재 스레드를 alertable 또는 nonalertable 대기 상태로 둔다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[ExInitializeFastMutex]]", "[[KeInitializeEvent]]", "[[KeInitializeMutex]]", "[[KeInitializeSemaphore]]", "[[KeInitializeTimer]]", "[[KeWaitForSingleObject]]", "[[Executive]]", "[[PreviousMode]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kewaitformultipleobjects"
---

## 공식 설명

> The KeWaitForMultipleObjects routine puts the current thread into an alertable or nonalertable wait state until any or all of a number of dispatcher objects are set to a signaled state or (optionally) until the wait times out.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Count` | in | The number of objects to be waited on. |  |
| `Object` | in | A pointer to an array of pointers to dispatcher objects (events, mutexes, semaphores, threads, and timers) for which the caller supplies the storage. |  |
| `WaitType` | in | The type of wait operation to perform. |  |
| `WaitReason` | in | The reason for the wait. | [[Executive]] |
| `WaitMode` | in | Whether the caller waits in KernelMode or UserMode. | [[PreviousMode]], [[PreviousMode]] |
| `Alertable` | in | A Boolean value that indicates whether the thread can be alerted while it is in the waiting state. |  |
| `Timeout` | in, optional | A pointer to a time-out value that specifies the absolute or relative time, in 100-nanosecond units, at which the wait is to be completed. |  |
| `WaitBlockArray` | out, optional | A pointer to a caller-allocated KWAIT_BLOCK array. |  |

## 반환값

KeWaitForMultipleObjects can return one of the following: | Return code | Description | |--|--| | STATUS_SUCCESS | The caller specified WaitAll for the _WaitType_ parameter and all dispatcher objects in the _Object_ array have been set to the signaled state. | | STATUS_ALERTED | The wait was…

## 출처

- Microsoft Learn: [KeWaitForMultipleObjects](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kewaitformultipleobjects)
