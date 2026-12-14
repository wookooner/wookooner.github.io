---
title: "KeDeregisterNmiCallback"
ko: "NMI 콜백 등록 해제"
kind: function
summary: "KeDeregisterNmiCallback 루틴은 KeRegisterNmiCallback으로 등록한 NMI(nonmaskable interrupt) 콜백의 등록을 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kederegisternmicallback"
---

## 공식 설명

> The KeDeregisterNmiCallback routine deregisters a nonmaskable interrupt (NMI) callback registered by KeRegisterNmiCallback.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Server 2003 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Handle` | in | Specifies the value returned by KeRegisterNmiCallback when the NMI callback was registered. |  |

## 반환값

The KeDeregisterNmiCallback routine returns STATUS_SUCCESS if the callback is successfully removed.

## 출처

- Microsoft Learn: [KeDeregisterNmiCallback](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kederegisternmicallback)
