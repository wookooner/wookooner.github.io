---
title: "KeLowerIrql"
ko: "IRQL을 원래 값으로 복원"
kind: function
summary: "KeLowerIrql 루틴은 현재 프로세서의 IRQL을 원래 값으로 복원한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kelowerirql"
---

## 공식 설명

> The KeLowerIrql routine restores the IRQL on the current processor to its original value.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | Hal.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NewIrql` | in | Specifies the IRQL that was returned from KeRaiseIrql or KeRaiseIrqlToDpcLevel. |  |

## 출처

- Microsoft Learn: [KeLowerIrql](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kelowerirql)
