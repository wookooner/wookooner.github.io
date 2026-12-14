---
title: "IoGetRemainingStackSize"
ko: "남은 스택 크기 조회"
kind: function
summary: "IoGetRemainingStackSize 루틴은 현재 사용 가능한 커널 모드 스택 공간의 크기를 반환한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetremainingstacksize"
---

## 공식 설명

> The IoGetRemainingStackSize routine returns the current amount of available kernel-mode stack space.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | See Remarks section. |
| 최소 지원 | Available starting with Windows 2000. |

## 반환값

IoGetRemainingStackSize returns the number of bytes of stack space in the current thread context.

## 출처

- Microsoft Learn: [IoGetRemainingStackSize](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetremainingstacksize)
