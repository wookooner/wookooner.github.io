---
title: "PsLookupThreadByThreadId"
ko: "스레드 ID로 ETHREAD 조회"
kind: function
summary: "스레드 ID를 받아 그 스레드의 ETHREAD 구조체에 대한 참조된 포인터를 반환한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-pslookupthreadbythreadid"
---

## 공식 설명

> The PsLookupThreadByThreadId routine accepts the thread ID of a thread and returns a referenced pointer to the ETHREAD structure of the thread.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ThreadId` | in | Specifies the thread ID of the thread. |  |
| `Thread` | out | Returns a referenced pointer to the ETHREAD structure of thread specified by the ThreadId. |  |

## 반환값

PsLookupThreadByThreadId returns STATUS_SUCCESS on success or an appropriate NTSTATUS value, such as: Return code Description STATUS_INVALID_PARAMETER The thread ID was not found.

## 출처

- Microsoft Learn: [PsLookupThreadByThreadId](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-pslookupthreadbythreadid)
