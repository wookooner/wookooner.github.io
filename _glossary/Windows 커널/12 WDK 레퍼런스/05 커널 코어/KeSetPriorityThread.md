---
title: "KeSetPriorityThread"
ko: "스레드 실행 우선순위 설정"
kind: function
summary: "KeSetPriorityThread 루틴은 드라이버가 생성한 스레드의 런타임 우선순위를 설정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesetprioritythread"
---

## 공식 설명

> The KeSetPriorityThread routine sets the run-time priority of a driver-created thread.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Thread` | in, out | Pointer to the driver-created thread. |  |
| `Priority` | in | Specifies the priority of the driver-created thread, usually to the real-time priority value, LOW_REALTIME_PRIORITY. |  |

## 반환값

KeSetPriorityThread returns the old priority of the thread.

## 출처

- Microsoft Learn: [KeSetPriorityThread](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesetprioritythread)
