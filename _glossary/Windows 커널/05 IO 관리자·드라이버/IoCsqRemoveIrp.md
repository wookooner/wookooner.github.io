---
title: "IoCsqRemoveIrp"
ko: "지정한 대기 요청 제거"
kind: "function"
aliases: []
summary: "큐 컨텍스트로 지정한 IRP를 취소 안전 큐에서 꺼낸다."
defined_in: "WDM 취소 안전 큐"
related: ["[[IRP]]"]
status: "draft"
decl: wdm
---

## 어떻게 쓰이나

큐 컨텍스트로 지정한 IRP를 취소 안전 큐에서 꺼낸다.

## 헷갈리는 점

큐에서 제거하는 것만으로 요청이 완료되지는 않는다.

## 확인 방법

[Cancel-Safe IRP Queues - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/cancel-safe-irp-queues)에서 `IoCsqRemoveIrp` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocsqremoveirp).

## 공식 레퍼런스 (Microsoft Learn)

> The IoCsqRemoveIrp routine removes a particular IRP from the queue.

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
| `Context` | in, out | Pointer to the IO_CSQ_IRP_CONTEXT structure that identifies the IRP to remove. |  |

### 반환값

This routine returns a pointer to the IRP that was removed from the queue, or NULL if that IRP has been canceled.

### 출처

- Microsoft Learn: [IoCsqRemoveIrp](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iocsqremoveirp)
