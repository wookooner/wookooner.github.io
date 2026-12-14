---
title: "IO_CSQ_PEEK_NEXT_IRP"
ko: "CSQ 다음 IRP 조회"
kind: function
summary: "CsqPeekNextIrp 루틴은 시스템이 드라이버가 구현한 cancel-safe IRP 큐에서 일치하는 다음 IRP를 찾는 데 사용한다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[I/O Manager]]"
related: ["[[IO_CSQ_ACQUIRE_LOCK]]", "[[IO_CSQ_COMPLETE_CANCELED_IRP]]", "[[IO_CSQ_INSERT_IRP]]", "[[IO_CSQ_INSERT_IRP_EX]]", "[[IO_CSQ_RELEASE_LOCK]]", "[[IO_CSQ_REMOVE_IRP]]", "[[IoCsqInitialize]]", "[[IoCsqInitializeEx]]", "[[IoCsqInsertIrp]]", "[[IoCsqInsertIrpEx]]", "[[IoCsqRemoveIrp]]", "[[IoCsqRemoveNextIrp]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-io_csq_peek_next_irp"
---

## 공식 설명

> The CsqPeekNextIrp routine is used by the system to find the next matching IRP in a driver-implemented, cancel-safe IRP queue.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Csq` | in | Pointer to the IO_CSQ structure for the cancel-safe IRP queue. |  |
| `Irp` | in, optional | Pointer to an IRP in the driver's IRP queue, or NULL to specify the beginning of the queue. |  |
| `PeekContext` | in, optional | Pointer to driver-defined context information. |  |

## 반환값

*CsqPeekNextIrp* returns the first IRP that follows *Irp* in the queue and matches *PeekContext*, or NULL if there is no matching IRP.

## 출처

- Microsoft Learn: [IO_CSQ_PEEK_NEXT_IRP](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-io_csq_peek_next_irp)
