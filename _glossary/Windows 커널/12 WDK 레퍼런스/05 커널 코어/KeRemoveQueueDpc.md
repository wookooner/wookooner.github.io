---
title: "KeRemoveQueueDpc"
ko: "DPC를 시스템 큐에서 제거"
kind: function
summary: "KeRemoveQueueDpc 루틴은 지정한 DPC 객체를 시스템 DPC 큐에서 제거한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keremovequeuedpc"
---

## 공식 설명

> The KeRemoveQueueDpc routine removes the specified DPC object from the system DPC queue.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Dpc` | in, out | A pointer to an initialized DPC object that was queued by a previous call to the KeInsertQueueDpc routine. |  |

## 반환값

KeRemoveQueueDpc returns TRUE if the DPC object is in the DPC queue.

## 출처

- Microsoft Learn: [KeRemoveQueueDpc](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keremovequeuedpc)
