---
title: "IoAllocateErrorLogEntry"
ko: "오류 로그 항목 할당"
kind: function
summary: "IoAllocateErrorLogEntry 루틴은 오류 로그 항목을 할당하고, 호출자가 I/O 오류에 대한 정보를 제공하는 데 사용하는 패킷에 대한 포인터를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IO_ERROR_LOG_PACKET]]", "[[IoFreeErrorLogEntry]]", "[[IoWriteErrorLogEntry]]", "[[UCHAR]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioallocateerrorlogentry"
---

## 공식 설명

> The IoAllocateErrorLogEntry routine allocates an error log entry, and returns a pointer to the packet that the caller uses to supply information about an I/O error.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `IoObject` | in | Pointer to a device object representing the device on which an I/O error occurred, or to a driver object representing the driver that found an error. |  |
| `EntrySize` | in | Specifies the size, in bytes, of the error log entry to be allocated. | [[UCHAR]] |

## 반환값

IoAllocateErrorLogEntry returns a pointer to the error log entry, or NULL if a log entry could not be allocated.

## 출처

- Microsoft Learn: [IoAllocateErrorLogEntry](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioallocateerrorlogentry)
