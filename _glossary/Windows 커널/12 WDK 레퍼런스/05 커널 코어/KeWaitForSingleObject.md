---
title: "KeWaitForSingleObject"
ko: "단일 디스패처 객체 대기"
kind: function
summary: "KeWaitForSingleObject 루틴은 지정한 디스패처 객체가 signaled 상태로 설정되거나 (선택적으로) 대기가 시간 초과될 때까지 현재 스레드를 대기 상태로 둔다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[ExInitializeFastMutex]]", "[[KeBugCheckEx]]", "[[KeInitializeEvent]]", "[[KeInitializeMutex]]", "[[KeInitializeSemaphore]]", "[[KeInitializeTimer]]", "[[KeWaitForMultipleObjects]]", "[[Executive]]", "[[PreviousMode]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kewaitforsingleobject"
---

## 공식 설명

> The KeWaitForSingleObject routine puts the current thread into a wait state until the given dispatcher object is set to a signaled state or (optionally) until the wait times out.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Object` | in | Pointer to an initialized dispatcher object (event, mutex, semaphore, thread, or timer) for which the caller supplies the storage. |  |
| `WaitReason` | in | Specifies the reason for the wait. | [[Executive]] |
| `WaitMode` | in | Specifies whether the caller waits in KernelMode or UserMode. | [[PreviousMode]], [[PreviousMode]] |
| `Alertable` | in | Specifies a Boolean value that is TRUE if the wait is alertable and FALSE otherwise. |  |
| `Timeout` | in, optional | Pointer to a time-out value that specifies the absolute or relative time, in 100-nanosecond units, at which the wait is to be completed. |  |

## 반환값

KeWaitForSingleObject can return one of the following.

## 출처

- Microsoft Learn: [KeWaitForSingleObject](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kewaitforsingleobject)
