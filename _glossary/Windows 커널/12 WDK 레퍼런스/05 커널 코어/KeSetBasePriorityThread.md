---
title: "KeSetBasePriorityThread"
ko: "스레드 기본 우선순위 설정"
kind: function
summary: "KeSetBasePriorityThread 루틴은 주어진 스레드의 현재 프로세스 기준 실행 우선순위를 설정한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[ntoskrnl.exe]]"
related: ["[[KeGetCurrentThread]]", "[[KeQueryPriorityThread]]", "[[KeSetPriorityThread]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-kesetbaseprioritythread"
---

## 공식 설명

> The KeSetBasePriorityThread routine sets the run-time priority, relative to the current process, for a given thread.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Thread` | in, out | Pointer to a dispatcher object of type KTHREAD. |  |
| `Increment` | in | Specifies the value to be added to the base priority of the process for the Thread. |  |

## 반환값

KeSetBasePriorityThread returns the previous base priority increment of the given thread.

## 출처

- Microsoft Learn: [KeSetBasePriorityThread](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-kesetbaseprioritythread)
