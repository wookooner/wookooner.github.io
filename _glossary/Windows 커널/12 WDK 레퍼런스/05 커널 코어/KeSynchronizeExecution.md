---
title: "KeSynchronizeExecution"
ko: "ISR과 루틴 실행 동기화"
kind: function
summary: "KeSynchronizeExecution 루틴은 지정한 루틴의 실행을 하나 이상의 인터럽트 객체 집합에 할당된 ISR(interrupt service routine)과 동기화한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesynchronizeexecution"
---

## 공식 설명

> The KeSynchronizeExecution routine synchronizes the execution of the specified routine with the interrupt service routine (ISR) that is assigned to a set of one or more interrupt objects.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DIRQL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Interrupt` | in, out | A pointer to a set of interrupt objects. |  |
| `SynchronizeRoutine` | in | Specifies a caller-supplied SynchCritSection routine whose execution is to be synchronized with the execution of the ISR assigned to the interrupt objects. |  |
| `SynchronizeContext` | in, optional | A pointer to a caller-supplied context value to be passed to the SynchCritSection routine when it is called. |  |

## 반환값

KeSynchronizeExecution returns TRUE if the operation succeeds.

## 출처

- Microsoft Learn: [KeSynchronizeExecution](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesynchronizeexecution)
