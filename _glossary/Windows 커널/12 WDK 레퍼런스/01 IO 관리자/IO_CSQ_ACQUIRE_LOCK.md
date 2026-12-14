---
title: "IO_CSQ_ACQUIRE_LOCK"
ko: "CSQ 락 획득"
kind: function
summary: "CsqAcquireLock 루틴은 시스템이 드라이버가 구현한 cancel-safe IRP 큐의 락을 획득하는 데 사용한다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[I/O Manager]]"
related: ["[[IO_CSQ_COMPLETE_CANCELED_IRP]]", "[[IO_CSQ_INSERT_IRP]]", "[[IO_CSQ_INSERT_IRP_EX]]", "[[IO_CSQ_PEEK_NEXT_IRP]]", "[[IO_CSQ_RELEASE_LOCK]]", "[[IO_CSQ_REMOVE_IRP]]", "[[IoCsqInitialize]]", "[[IoCsqInitializeEx]]", "[[IoCsqInsertIrp]]", "[[IoCsqInsertIrpEx]]", "[[IoCsqRemoveIrp]]", "[[IoCsqRemoveNextIrp]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-io_csq_acquire_lock"
---

## 공식 설명

> The CsqAcquireLock routine is used by the system to acquire the lock for a driver-implemented, cancel-safe IRP queue.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | See Remarks section. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Csq` | in | Pointer to the IO_CSQ structure for the cancel-safe IRP queue. |  |
| `Irql` | out | Pointer to a variable that the *CsqAcquireLock* routine can use to store the current IRQL. | [[IO_CSQ_RELEASE_LOCK]] |

## 출처

- Microsoft Learn: [IO_CSQ_ACQUIRE_LOCK](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-io_csq_acquire_lock)
