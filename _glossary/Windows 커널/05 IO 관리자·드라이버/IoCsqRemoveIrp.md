---
title: "IoCsqRemoveIrp"
ko: "지정한 대기 요청 제거"
kind: "function"
aliases: []
summary: "큐 컨텍스트로 지정한 IRP를 취소 안전 큐에서 꺼낸다."
defined_in: "WDM 취소 안전 큐"
related: ["[[IRP]]"]
status: "draft"
---

## 어떻게 쓰이나

큐 컨텍스트로 지정한 IRP를 취소 안전 큐에서 꺼낸다.

## 헷갈리는 점

큐에서 제거하는 것만으로 요청이 완료되지는 않는다.

## 확인 방법

[Cancel-Safe IRP Queues - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/cancel-safe-irp-queues)에서 `IoCsqRemoveIrp` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocsqremoveirp).
