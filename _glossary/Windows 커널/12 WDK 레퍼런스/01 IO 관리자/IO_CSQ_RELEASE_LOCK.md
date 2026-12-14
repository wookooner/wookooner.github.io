---
title: "IO_CSQ_RELEASE_LOCK"
ko: "CSQ 락 해제"
kind: function
summary: "CsqReleaseLock 루틴은 시스템이 CsqAcquireLock으로 획득한 락을 해제하는 데 사용한다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[I/O Manager]]"
related: ["[[IO_CSQ_ACQUIRE_LOCK]]", "[[IO_CSQ_COMPLETE_CANCELED_IRP]]", "[[IO_CSQ_INSERT_IRP]]", "[[IO_CSQ_INSERT_IRP_EX]]", "[[IO_CSQ_PEEK_NEXT_IRP]]", "[[IO_CSQ_REMOVE_IRP]]", "[[IoCsqInitialize]]", "[[IoCsqInitializeEx]]", "[[IoCsqInsertIrp]]", "[[IoCsqInsertIrpEx]]", "[[IoCsqRemoveIrp]]", "[[IoCsqRemoveNextIrp]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-io_csq_release_lock"
---

## 공식 설명

> The CsqReleaseLock routine is used by the system to release the lock that was acquired using CsqAcquireLock.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Csq` | in | Pointer to the IO_CSQ structure for the cancel-safe IRP queue. |  |
| `Irql` | in | Specifies an IRQL. | [[IO_CSQ_ACQUIRE_LOCK]] |

## 출처

- Microsoft Learn: [IO_CSQ_RELEASE_LOCK](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-io_csq_release_lock)
