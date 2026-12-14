---
title: "KeSaveExtendedProcessorState"
ko: "확장 프로세서 상태 저장"
kind: function
summary: "KeSaveExtendedProcessorState 루틴은 확장 프로세서 상태 정보를 저장한다."
defined_in: "wdm.h · Ntoskrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesaveextendedprocessorstate"
---

## 공식 설명

> The KeSaveExtendedProcessorState routine saves extended processor state information.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | Ntoskrnl.lib · Ntoskrnl.exe |
| 최소 지원 | Available in Windows 7 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Mask` | in | A 64-bit feature mask. |  |
| `XStateSave` | out | A pointer to a caller-allocated buffer into which the routine writes an XSTATE_SAVE structure. |  |

## 반환값

KeSaveExtendedProcessorState returns STATUS_SUCCESS if the call is successful.

## 출처

- Microsoft Learn: [KeSaveExtendedProcessorState](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesaveextendedprocessorstate)
