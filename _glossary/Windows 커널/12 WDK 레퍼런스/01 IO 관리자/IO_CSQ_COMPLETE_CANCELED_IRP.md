---
title: "IO_CSQ_COMPLETE_CANCELED_IRP"
ko: "취소된 IRP 완료"
kind: function
summary: "CsqCompleteCanceledIrp 루틴은 시스템이 드라이버에 취소된 IRP를 완료할 수 있음을 알리는 데 사용한다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[I/O Manager]]"
related: ["[[IO_CSQ_INSERT_IRP]]", "[[IO_CSQ_INSERT_IRP_EX]]", "[[IO_CSQ_PEEK_NEXT_IRP]]", "[[IO_CSQ_RELEASE_LOCK]]", "[[IO_CSQ_REMOVE_IRP]]", "[[IoCompleteRequest]]", "[[IoCsqInitialize]]", "[[IoCsqInitializeEx]]", "[[IoCsqInsertIrp]]", "[[IoCsqInsertIrpEx]]", "[[IoCsqRemoveIrp]]", "[[IoCsqRemoveNextIrp]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-io_csq_complete_canceled_irp"
---

## 공식 설명

> The CsqCompleteCanceledIrp routine is used by the system to signal to the driver that it can complete a canceled IRP.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Csq` | in | Pointer to the IO_CSQ structure for the cancel-safe IRP queue. |  |
| `Irp` | in | Pointer to the IRP to be canceled. |  |

## 출처

- Microsoft Learn: [IO_CSQ_COMPLETE_CANCELED_IRP](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-io_csq_complete_canceled_irp)
