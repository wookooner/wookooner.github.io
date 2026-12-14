---
title: "IoCsqInsertIrp"
ko: "취소 안전 큐에 요청 삽입"
kind: "function"
aliases: []
summary: "취소 처리와 조율하면서 IRP를 드라이버의 큐에 넣는다."
defined_in: "WDM 취소 안전 큐"
related: ["[[IRP]]"]
status: "draft"
decl: wdm
---

## 어떻게 쓰이나

취소 처리와 조율하면서 IRP를 드라이버의 큐에 넣는다.

## 헷갈리는 점

연결 리스트에 직접 노드를 추가하는 동작만으로 같은 취소 규약이 보장되지는 않는다.

## 확인 방법

[Cancel-Safe IRP Queues - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/cancel-safe-irp-queues)에서 `IoCsqInsertIrp` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocsqinsertirp).

## 공식 레퍼런스 (Microsoft Learn)

> The IoCsqInsertIrp routine inserts an IRP in the driver's cancel-safe IRP queue.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows XP and later versions of Windows. Drivers that must also work in Windows 2000 and Windows 98/Me can instead link to Csq.lib to use the routine. |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Csq` | in, out | Pointer to the IO_CSQ structure for the driver's cancel-safe IRP queue. |  |
| `Irp` | in, out | Pointer to the IRP to be queued. |  |
| `Context` | out, optional | Pointer to an IO_CSQ_IRP_CONTEXT structure. |  |

### 출처

- Microsoft Learn: [IoCsqInsertIrp](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iocsqinsertirp)
