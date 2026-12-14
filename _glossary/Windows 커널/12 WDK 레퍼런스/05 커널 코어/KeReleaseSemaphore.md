---
title: "KeReleaseSemaphore"
ko: "세마포어 객체 해제"
kind: function
summary: "KeReleaseSemaphore 루틴은 지정한 세마포어 객체를 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeInitializeSemaphore]]", "[[KeReadStateSemaphore]]", "[[KeWaitForMultipleObjects]]", "[[KeWaitForSingleObject]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kereleasesemaphore"
---

## 공식 설명

> The KeReleaseSemaphore routine releases the specified semaphore object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Semaphore` | in, out | A pointer to an initialized semaphore object for which the caller provides the storage. |  |
| `Increment` | in | Specifies the priority increment to be applied if releasing the semaphore causes a wait to be satisfied. |  |
| `Adjustment` | in | Specifies a value to be added to the current semaphore count. |  |
| `Wait` | in | Specifies whether the call to KeReleaseSemaphore is to be followed immediately by a call to one of the KeWait*Xxx* routines. | [[KeWaitForMultipleObjects]], [[KeWaitForSingleObject]] |

## 반환값

If the return value is zero, the previous state of the semaphore object is not-signaled.

## 출처

- Microsoft Learn: [KeReleaseSemaphore](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kereleasesemaphore)
