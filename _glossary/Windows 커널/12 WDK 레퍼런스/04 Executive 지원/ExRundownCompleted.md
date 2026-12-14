---
title: "ExRundownCompleted"
ko: "런다운 완료 표시"
kind: function
summary: "ExRundownCompleted 루틴은 공유 객체의 런다운 상태를 갱신하여 객체의 런다운이 완료되었음을 나타낸다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exrundowncompleted"
---

## 공식 설명

> The ExRundownCompleted routine updates the run-down status of a shared object to indicate that the run down of the object has completed.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows XP. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `RunRef` | out | A pointer to an EX_RUNDOWN_REF structure that was initialized by a previous call to the ExInitializeRundownProtection routine. |  |

## 출처

- Microsoft Learn: [ExRundownCompleted](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exrundowncompleted)
