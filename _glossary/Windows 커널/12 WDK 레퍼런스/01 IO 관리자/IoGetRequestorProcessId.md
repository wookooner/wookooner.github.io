---
title: "IoGetRequestorProcessId"
ko: "요청자 프로세스 ID 반환"
kind: function
summary: "IoGetRequestorProcessId 루틴은 주어진 I/O 작업을 원래 요청한 스레드의 고유한 32비트 프로세스 ID를 반환한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetrequestorprocessid"
---

## 공식 설명

> The IoGetRequestorProcessId routine returns the unique 32-bit process ID for the thread that originally requested a given I/O operation.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irp` | in | A pointer to the I/O request packet (IRP) for the specified I/O operation. |  |

## 반환값

IoGetRequestorProcessId returns the process ID for the thread that requested the I/O operation.

## 출처

- Microsoft Learn: [IoGetRequestorProcessId](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetrequestorprocessid)
