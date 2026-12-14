---
title: "KeQueryRuntimeThread"
ko: "스레드 누적 실행 시간 조회"
kind: function
summary: "KeQueryRuntimeThread 루틴은 스레드의 누적 커널 모드 및 사용자 모드 실행 시간을 클록 틱 단위로 보고한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryruntimethread"
---

## 공식 설명

> The KeQueryRuntimeThread routine reports the accumulated kernel-mode and user-mode run time of a thread, in clock ticks.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows XP. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Thread` | in | Pointer to a dispatcher object of type KTHREAD. |  |
| `UserTime` | out | Pointer to the memory location where KeQueryRuntimeThread returns the accumulated user-mode run time of the current thread, in clock ticks. |  |

## 반환값

KeQueryRuntimeThread returns the accumulated kernel-mode run time of the current thread, in clock ticks.

## 출처

- Microsoft Learn: [KeQueryRuntimeThread](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryruntimethread)
