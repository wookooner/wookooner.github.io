---
title: "KdEnableDebugger"
ko: "커널 디버거 재활성화"
kind: function
summary: "KdEnableDebugger 루틴은 KdDisableDebugger 루틴 호출로 비활성화된 커널 디버거를 다시 활성화한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kdenabledebugger"
---

## 공식 설명

> The KdEnableDebugger routine re-enables the kernel debugger after a call to the KdDisableDebugger routine disables the kernel debugger.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Microsoft Windows 2000 and later versions of Windows. |

## 반환값

KdEnableDebugger returns STATUS_SUCCESS if the kernel debugger was successfully re-enabled.

## 출처

- Microsoft Learn: [KdEnableDebugger](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kdenabledebugger)
