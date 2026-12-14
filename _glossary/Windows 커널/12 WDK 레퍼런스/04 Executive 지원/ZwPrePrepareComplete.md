---
title: "ZwPrePrepareComplete"
ko: "사전 준비 완료를 KTM에 통지"
kind: function
summary: "ZwPrePrepareComplete 루틴이 호출하는 리소스 관리자가 트랜잭션 데이터의 예비 준비를 마쳤음을 KTM에 알리는 방법을 설명한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwprepreparecomplete"
---

## 공식 설명

> Learn how the ZwPrePrepareComplete routine notifies KTM that the calling resource manager has finished preliminary preparation of a transaction's data.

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

ZwPrePrepareComplete returns STATUS_SUCCESS if the operation succeeds.

## 출처

- Microsoft Learn: [ZwPrePrepareComplete](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwprepreparecomplete)
