---
title: "ExInitializeRundownProtection"
ko: "런다운 보호 초기화"
kind: function
summary: "ExInitializeRundownProtection 루틴은 공유 객체에 대한 런다운 보호를 초기화한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinitializerundownprotection"
---

## 공식 설명

> The ExInitializeRundownProtection routine initializes run-down protection on a shared object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows XP. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `RunRef` | out | A pointer to a caller-allocated EX_RUNDOWN_REF structure that is to be initialized. |  |

## 출처

- Microsoft Learn: [ExInitializeRundownProtection](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinitializerundownprotection)
