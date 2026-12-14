---
title: "KeInsertQueueDpc"
ko: "DPC를 큐에 넣기"
kind: function
summary: "DPC를 실행 대기열에 넣는다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KDEFERRED_ROUTINE]]", "[[KeInitializeDpc]]", "[[KeRemoveQueueDpc]]", "[[KeInitializeThreadedDpc]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinsertqueuedpc"
---

## 공식 설명

> The KeInsertQueueDpc routine queues a DPC for execution.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Dpc` | in, out | Pointer to the KDPC structure for the DPC object. | [[KeInitializeDpc]], [[KeInitializeThreadedDpc]] |
| `SystemArgument1` | in, optional | Specifies driver-determined context data. | [[KDEFERRED_ROUTINE]] |
| `SystemArgument2` | in, optional | Specifies driver-determined context data. | [[KDEFERRED_ROUTINE]] |

## 반환값

If the specified DPC object is not currently in a DPC queue, KeInsertQueueDpc queues the DPC and returns TRUE.

## 출처

- Microsoft Learn: [KeInsertQueueDpc](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinsertqueuedpc)
