---
title: "KeRestoreExtendedProcessorState"
ko: "확장 프로세서 상태 복원"
kind: function
summary: "KeRestoreExtendedProcessorState 루틴은 이전에 저장한 확장 프로세서 상태 정보를 복원한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kerestoreextendedprocessorstate"
---

## 공식 설명

> The KeRestoreExtendedProcessorState routine restores extended processor state information that was previously saved.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 7 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `XStateSave` | in | A pointer to an XSTATE_SAVE structure that contains the extended processor state information to restore. |  |

## 출처

- Microsoft Learn: [KeRestoreExtendedProcessorState](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kerestoreextendedprocessorstate)
