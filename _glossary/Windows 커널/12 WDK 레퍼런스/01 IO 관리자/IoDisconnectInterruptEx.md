---
title: "IoDisconnectInterruptEx"
ko: "인터럽트 연결 해제(Ex)"
kind: function
summary: "자세한 내용은 WdmlibIoDisconnectInterruptEx 함수를 참조한다. #define IoDisconnectInterruptEx WdmlibIoDisconnectInterruptEx"
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iodisconnectinterruptex"
---

## 공식 설명

> For more information, see the WdmlibIoDisconnectInterruptEx function.#define IoDisconnectInterruptEx WdmlibIoDisconnectInterruptEx

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib; Iointex.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows Vista. Drivers that must also work Microsoft Windows 2000, Windows XP, or Windows Server 2003 can instead link to Iointex.lib to use the routine. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Parameters` | in, out | For more information, see the WdmlibIoDisconnectInterruptEx function. |  |

## 출처

- Microsoft Learn: [IoDisconnectInterruptEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iodisconnectinterruptex)
