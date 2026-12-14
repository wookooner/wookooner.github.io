---
title: "ExAcquireRundownProtectionEx"
ko: "런다운 보호 획득(Ex)"
kind: function
summary: "ExAcquireRundownProtectionEx 루틴은 호출자가 공유 객체에 안전하게 접근할 수 있도록 해당 객체에 대한 런다운 보호를 획득하려 시도한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirerundownprotectionex"
---

## 공식 설명

> The ExAcquireRundownProtectionEx routine tries to acquire run-down protection on a shared object so the caller can safely access the object.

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
| `Count` | in | The amount by which to increment to the run-down instance count of the object. |  |

## 반환값

ExAcquireRundownProtectionEx returns TRUE if the routine successfully acquires run-down protection for the caller.

## 출처

- Microsoft Learn: [ExAcquireRundownProtectionEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirerundownprotectionex)
