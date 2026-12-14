---
title: "ExAcquireRundownProtection"
ko: "런다운 보호 획득"
kind: function
summary: "ExAcquireRundownProtection 루틴은 호출자가 공유 객체에 안전하게 접근할 수 있도록 해당 객체에 대한 런다운 보호를 획득하려 시도한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirerundownprotection"
---

## 공식 설명

> The ExAcquireRundownProtection routine tries to acquire run-down protection on a shared object so the caller can safely access the object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows XP. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `RunRef` | in, out | A pointer to an EX_RUNDOWN_REF structure that was initialized by a previous call to the ExInitializeRundownProtection routine. |  |

## 반환값

ExAcquireRundownProtection returns TRUE if the routine successfully acquires run-down protection for the caller.

## 출처

- Microsoft Learn: [ExAcquireRundownProtection](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirerundownprotection)
