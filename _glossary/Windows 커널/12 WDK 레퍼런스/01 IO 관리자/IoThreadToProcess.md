---
title: "IoThreadToProcess"
ko: "스레드의 프로세스 반환"
kind: function
summary: "IoThreadToProcess 루틴은 지정한 스레드의 프로세스에 대한 포인터를 반환한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iothreadtoprocess"
---

## 공식 설명

> The IoThreadToProcess routine returns a pointer to the process for the specified thread.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Thread` | in | Thread whose process is to be returned. |  |

## 반환값

IoThreadToProcess returns a pointer to the thread's process.

## 출처

- Microsoft Learn: [IoThreadToProcess](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iothreadtoprocess)
