---
title: "ZwSinglePhaseReject"
ko: "단일 단계 커밋 거부 통지"
kind: function
summary: "ZwSinglePhaseReject 루틴이 호출하는 리소스 관리자가 지정한 enlistment에 대해 단일 단계 커밋 작업을 지원하지 않을 것임을 KTM에 알리는 방법을 설명한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwsinglephasereject"
---

## 공식 설명

> Learn how the ZwSinglePhaseReject routine informs KTM that the calling resource manager will not support single-phase commit operations for a specified enlistment.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Vista and later operating system versions. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `EnlistmentHandle` | in | A handle to an enlistment object that was obtained by a previous call to ZwCreateEnlistment or ZwOpenEnlistment. |  |
| `TmVirtualClock` | in, optional | A pointer to a virtual clock value. |  |

## 반환값

ZwSinglePhaseReject returns STATUS_SUCCESS if the operation succeeds.

## 출처

- Microsoft Learn: [ZwSinglePhaseReject](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwsinglephasereject)
