---
title: "KeQueryPriorityThread"
ko: "스레드 우선순위 반환"
kind: function
summary: "KeQueryPriorityThread 루틴은 특정 스레드의 현재 우선순위를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryprioritythread"
---

## 공식 설명

> The KeQueryPriorityThread routine returns the current priority of a particular thread.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Thread` | in | Pointer to a dispatcher object of type KTHREAD. |  |

## 반환값

KeQueryPriorityThread returns the current priority of the specified thread.

## 출처

- Microsoft Learn: [KeQueryPriorityThread](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryprioritythread)
