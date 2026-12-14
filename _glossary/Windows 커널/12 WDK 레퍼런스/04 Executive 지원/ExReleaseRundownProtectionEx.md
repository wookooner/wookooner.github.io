---
title: "ExReleaseRundownProtectionEx"
ko: "런다운 보호 해제(Ex)"
kind: function
summary: "ExReleaseRundownProtectionEx 루틴은 호출자가 이전에 ExAcquireRundownProtectionEx 루틴을 호출하여 획득한 런다운 보호를 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleaserundownprotectionex"
---

## 공식 설명

> The ExReleaseRundownProtectionEx routine releases run-down protection that the caller previously acquired by calling the ExAcquireRundownProtectionEx routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows Server 2003. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `RunRef` | in, out | A pointer to an EX_RUNDOWN_REF structure that was initialized by a previous call to the ExInitializeRundownProtection routine. |  |
| `Count` | in | The amount by which to decrement to the run-down instance count of the object. |  |

## 출처

- Microsoft Learn: [ExReleaseRundownProtectionEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleaserundownprotectionex)
