---
title: "ZwReadOnlyEnlistment"
ko: "enlistment 읽기 전용 설정"
kind: function
summary: "ZwReadOnlyEnlistment 루틴이 지정한 enlistment를 읽기 전용으로 설정하는 방법을 설명한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwreadonlyenlistment"
---

## 공식 설명

> Learn how the ZwReadOnlyEnlistment routine sets a specified enlistment to be read-only.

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

ZwReadOnlyEnlistment returns STATUS_SUCCESS if the operation succeeds.

## 출처

- Microsoft Learn: [ZwReadOnlyEnlistment](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwreadonlyenlistment)
