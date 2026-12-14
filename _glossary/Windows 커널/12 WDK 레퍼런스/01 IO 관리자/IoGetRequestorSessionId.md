---
title: "IoGetRequestorSessionId"
ko: "요청자 세션 ID 반환"
kind: function
summary: "IoGetRequestorSessionId 루틴은 주어진 I/O 작업을 원래 요청한 프로세스의 세션 ID를 반환한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[IoGetRequestorProcess]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetrequestorsessionid"
---

## 공식 설명

> The IoGetRequestorSessionId routine returns the session ID for the process that originally requested a given I/O operation.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows Server 2003 SP1 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irp` | in | A pointer to the I/O request packet (IRP) for the I/O operation. |  |
| `pSessionId` | out | A pointer to a caller-allocated variable that receives the session ID for the process that requested the I/O operation. |  |

## 반환값

IoGetRequestorSessionId returns STATUS_SUCCESS if the session ID is successfully returned, and returns STATUS_UNSUCCESSFUL otherwise.

## 출처

- Microsoft Learn: [IoGetRequestorSessionId](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetrequestorsessionid)
