---
title: "KdPrintEx"
ko: "조건부 디버거 문자열 출력"
kind: function
summary: "KdPrintEx 매크로는 지정한 조건이 충족되면 문자열을 커널 디버거로 보내며, 호출에는 이중 괄호가 필요하다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[DbgPrint]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kdprintex"
---

## 공식 설명

> The KdPrintEx macro sends a string to the kernel debugger if the conditions you specify are met.A call to KdPrintEx requires double parentheses.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 라이브러리 | NtosKrnl.lib (See DbgPrintEx.) · NtosKrnl.exe |
| 최소 지원 | Available in Microsoft Windows XP and later. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `_x_` |  |  |  |

## 출처

- Microsoft Learn: [KdPrintEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kdprintex)
