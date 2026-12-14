---
title: "IoGetRequestorProcess"
ko: "요청자 프로세스 반환"
kind: function
summary: "IoGetRequestorProcess 루틴은 주어진 I/O 작업을 원래 요청한 스레드의 프로세스 포인터를 반환한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetrequestorprocess"
---

## 공식 설명

> The IoGetRequestorProcess routine returns a process pointer for the thread that originally requested a given I/O operation.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irp` | in | A pointer to the I/O request packet (IRP) for the I/O operation. |  |

## 반환값

IoGetRequestorProcess returns a process pointer for the thread that requested the I/O operation.

## 출처

- Microsoft Learn: [IoGetRequestorProcess](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetrequestorprocess)
