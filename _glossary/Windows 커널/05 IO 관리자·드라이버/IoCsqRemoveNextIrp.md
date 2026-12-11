---
title: "IoCsqRemoveNextIrp"
ko: "다음 대기 요청 제거"
kind: "function"
aliases: []
summary: "선택 조건에 맞는 다음 IRP를 취소 안전 큐에서 꺼낸다."
defined_in: "WDM 취소 안전 큐"
related: ["[[IRP]]"]
status: "draft"
---

## 어떻게 쓰이나

선택 조건에 맞는 다음 IRP를 취소 안전 큐에서 꺼낸다.

## 헷갈리는 점

일치하는 요청이 없을 수 있으므로 반환값을 확인한다.

## 확인 방법

[Cancel-Safe IRP Queues - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/cancel-safe-irp-queues)에서 `IoCsqRemoveNextIrp` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocsqremovenextirp).
