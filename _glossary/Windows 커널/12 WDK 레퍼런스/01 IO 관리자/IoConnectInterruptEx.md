---
title: "IoConnectInterruptEx"
ko: "인터럽트 연결(Ex)"
kind: function
summary: "자세한 내용은 WdmlibIoConnectInterruptEx 함수를 참조한다. #define IoConnectInterruptEx WdmlibIoConnectInterruptEx"
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioconnectinterruptex"
---

## 공식 설명

> For more information, see the WdmlibIoConnectInterruptEx function.#define IoConnectInterruptEx WdmlibIoConnectInterruptEx

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available on Windows Vista and later versions of the Windows operating system. Drivers that must also work on Windows 2000, Windows XP, or Windows Server 2003 can instead link to Iointex.lib to use the routine. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Parameters` | in, out | For more information, see the WdmlibIoConnectInterruptEx function. |  |

## 반환값

For more information, see the WdmlibIoConnectInterruptEx function.

## 출처

- Microsoft Learn: [IoConnectInterruptEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioconnectinterruptex)
