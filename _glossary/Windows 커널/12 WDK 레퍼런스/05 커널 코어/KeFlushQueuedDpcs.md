---
title: "KeFlushQueuedDpcs"
ko: "큐의 모든 DPC 완료 대기"
kind: function
summary: "KeFlushQueuedDpcs 루틴은 모든 프로세서에서 큐에 있는 모든 DPC가 실행된 후 반환된다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keflushqueueddpcs"
---

## 공식 설명

> The KeFlushQueuedDpcs routine returns after all queued DPCs on all processors have executed.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows XP with SP2 and Windows Server 2003. |

## 출처

- Microsoft Learn: [KeFlushQueuedDpcs](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keflushqueueddpcs)
