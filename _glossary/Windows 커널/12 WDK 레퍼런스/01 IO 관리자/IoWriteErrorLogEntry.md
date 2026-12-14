---
title: "IoWriteErrorLogEntry"
ko: "오류 로그 패킷 큐잉"
kind: function
summary: "wdm.h의 IoWriteErrorLogEntry 루틴은 지정한 오류 로그 패킷을 시스템 오류 로깅 스레드의 큐에 넣는다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowriteerrorlogentry"
---

## 공식 설명

> The IoWriteErrorLogEntry routine in wdm.h queues a given error log packet to the system error logging thread.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ElEntry` | in | Pointer to the error log packet the driver has allocated with IoAllocateErrorLogEntry and filled in by the caller. |  |

## 출처

- Microsoft Learn: [IoWriteErrorLogEntry](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowriteerrorlogentry)
