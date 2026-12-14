---
title: "KdBreakPointWithStatus"
ko: "Status와 함께 디버거 진입"
kind: function
summary: "KdBreakPointWithStatus 매크로는 커널 디버거로 진입하고 Status 값을 디버거로 보낸다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kdbreakpointwithstatus"
---

## 공식 설명

> The KdBreakPointWithStatus macro breaks into the kernel debugger and sends the value of Status to the debugger.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Available in Microsoft Windows 2000 and later. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `s` | in | Specifies a ULONG value to be sent to the debugger (for example, a status code or an address). |  |

## 출처

- Microsoft Learn: [KdBreakPointWithStatus](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kdbreakpointwithstatus)
