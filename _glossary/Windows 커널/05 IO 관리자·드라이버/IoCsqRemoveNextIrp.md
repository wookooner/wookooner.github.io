---
title: "IoCsqRemoveNextIrp"
ko: "다음 대기 요청 제거"
kind: "function"
aliases: []
summary: "선택 조건에 맞는 다음 IRP를 취소 안전 큐에서 꺼낸다."
defined_in: "WDM 취소 안전 큐"
related: ["[[IRP]]"]
status: "draft"
decl: wdm
---

## 어떻게 쓰이나

선택 조건에 맞는 다음 IRP를 취소 안전 큐에서 꺼낸다.

## 헷갈리는 점

일치하는 요청이 없을 수 있으므로 반환값을 확인한다.

## 확인 방법

[Cancel-Safe IRP Queues - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/cancel-safe-irp-queues)에서 `IoCsqRemoveNextIrp` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocsqremovenextirp).

## 공식 레퍼런스 (Microsoft Learn)

> The IoCsqRemoveNextIrp routine removes the next matching IRP in the queue.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows XP and later versions of Windows. Drivers that must also work on Windows 2000 and Windows 98/Me can instead link to Csq.lib to use the routine. |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Csq` | in, out | Pointer to the driver's dispatch table for cancel-safe IRP queues. |  |
| `PeekContext` | in, optional | A pointer to a driver-defined context value. |  |

### 반환값

This routine returns a pointer to the next matching IRP in the queue, or NULL if no more IRPs are available.

### 출처

- Microsoft Learn: [IoCsqRemoveNextIrp](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iocsqremovenextirp)
