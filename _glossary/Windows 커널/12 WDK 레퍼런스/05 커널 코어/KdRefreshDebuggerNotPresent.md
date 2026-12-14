---
title: "KdRefreshDebuggerNotPresent"
ko: "KD_DEBUGGER_NOT_PRESENT 갱신"
kind: function
summary: "KdRefreshDebuggerNotPresent 매크로는 KD_DEBUGGER_NOT_PRESENT 전역 커널 변수의 값을 갱신한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kdrefreshdebuggernotpresent"
---

## 공식 설명

> The KdRefreshDebuggerNotPresent macro refreshes the value of the KD_DEBUGGER_NOT_PRESENT global kernel variable.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 반환값

KdRefreshDebuggerNotPresent returns the value of KD_DEBUGGER_NOT_PRESENT.

## 출처

- Microsoft Learn: [KdRefreshDebuggerNotPresent](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kdrefreshdebuggernotpresent)
