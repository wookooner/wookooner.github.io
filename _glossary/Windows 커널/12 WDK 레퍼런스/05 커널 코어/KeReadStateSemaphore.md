---
title: "KeReadStateSemaphore"
ko: "세마포어 상태 읽기"
kind: function
summary: "KeReadStateSemaphore 루틴은 지정한 세마포어 객체의 현재 상태(signaled 또는 not-signaled)를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kereadstatesemaphore"
---

## 공식 설명

> The KeReadStateSemaphore routine returns the current state, signaled or not-signaled, of the specified semaphore object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Semaphore` | in | Pointer to an initialized semaphore object for which the caller provides the storage. |  |

## 반환값

If the return value is zero, the semaphore object is set to a not-signaled state.

## 출처

- Microsoft Learn: [KeReadStateSemaphore](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kereadstatesemaphore)
