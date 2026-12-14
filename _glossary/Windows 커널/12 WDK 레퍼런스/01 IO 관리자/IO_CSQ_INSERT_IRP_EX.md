---
title: "IO_CSQ_INSERT_IRP_EX"
ko: "CSQ에 IRP 삽입(확장)"
kind: function
summary: "CsqInsertIrpEx 루틴은 시스템이 드라이버가 구현한 cancel-safe IRP 큐에 IRP를 삽입하는 데 사용한다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[I/O Manager]]"
related: ["[[IO_CSQ_ACQUIRE_LOCK]]", "[[IO_CSQ_COMPLETE_CANCELED_IRP]]", "[[IO_CSQ_INSERT_IRP]]", "[[IO_CSQ_PEEK_NEXT_IRP]]", "[[IO_CSQ_RELEASE_LOCK]]", "[[IO_CSQ_REMOVE_IRP]]", "[[IoCsqInitialize]]", "[[IoCsqInitializeEx]]", "[[IoCsqInsertIrp]]", "[[IoCsqInsertIrpEx]]", "[[IoCsqRemoveIrp]]", "[[IoCsqRemoveNextIrp]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-io_csq_insert_irp_ex"
---

## 공식 설명

> The CsqInsertIrpEx routine is used by the system to insert an IRP into a driver-implemented, cancel-safe IRP queue.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Csq` | in | Pointer to the IO_CSQ structure for the cancel-safe IRP queue. |  |
| `Irp` | in | Pointer to the IRP to insert into the IRP queue. |  |
| `InsertContext` | in | Pointer to driver-defined context for the insert operation. |  |

## 반환값

*CsqInsertIrpEx* returns STATUS_SUCCESS if the IRP has been successfully inserted, or the appropriate error code on failure.

## 출처

- Microsoft Learn: [IO_CSQ_INSERT_IRP_EX](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-io_csq_insert_irp_ex)
