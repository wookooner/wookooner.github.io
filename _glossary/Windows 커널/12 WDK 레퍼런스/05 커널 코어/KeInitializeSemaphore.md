---
title: "KeInitializeSemaphore"
ko: "세마포어 객체 초기화"
kind: function
summary: "KeInitializeSemaphore 루틴은 지정한 카운트로 세마포어 객체를 초기화하고 카운트가 도달할 수 있는 상한을 지정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializesemaphore"
---

## 공식 설명

> The KeInitializeSemaphore routine initializes a semaphore object with a specified count and specifies an upper limit that the count can attain.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Semaphore` | out | Pointer to a dispatcher object of type semaphore, for which the caller provides the storage. |  |
| `Count` | in | Specifies the initial count value to be assigned to the semaphore. |  |
| `Limit` | in | Specifies the maximum count value that the semaphore can attain. |  |

## 출처

- Microsoft Learn: [KeInitializeSemaphore](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializesemaphore)
