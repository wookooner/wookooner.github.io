---
title: "PsIsThreadTerminating"
ko: "스레드 종료 중 여부 확인"
kind: function
summary: "PsIsThreadTerminating 루틴은 스레드가 종료 중인지 확인한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psisthreadterminating"
---

## 공식 설명

> The PsIsThreadTerminating routine checks whether a thread is terminating.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Thread` | in | A pointer to the thread to be checked for termination. |  |

## 반환값

The PsIsThreadTerminating routine returns TRUE if the thread is terminating, otherwise FALSE.

## 출처

- Microsoft Learn: [PsIsThreadTerminating](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psisthreadterminating)
