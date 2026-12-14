---
title: "IoGetInitialStack"
ko: "스레드 스택 기준 주소 조회"
kind: function
summary: "IoGetInitialStack 루틴은 현재 스레드 스택의 기준 주소를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetinitialstack"
---

## 공식 설명

> The IoGetInitialStack routine returns the base address of the current thread's stack.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 반환값

IoGetInitialStack returns the initial base address of the current thread's stack.

## 출처

- Microsoft Learn: [IoGetInitialStack](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetinitialstack)
