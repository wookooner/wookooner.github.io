---
title: "KdDisableDebugger"
ko: "커널 디버거 비활성화"
kind: function
summary: "KdDisableDebugger 루틴은 커널 디버거를 비활성화한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kddisabledebugger"
---

## 공식 설명

> The KdDisableDebugger routine disables the kernel debugger.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Microsoft Windows 2000 and later versions of Windows. |

## 반환값

KdDisableDebugger returns STATUS_SUCCESS if the kernel debugger was successfully disabled.

## 출처

- Microsoft Learn: [KdDisableDebugger](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kddisabledebugger)
