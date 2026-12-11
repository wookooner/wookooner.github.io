---
title: "IoCsqInsertIrp"
ko: "취소 안전 큐에 요청 삽입"
kind: "function"
aliases: []
summary: "취소 처리와 조율하면서 IRP를 드라이버의 큐에 넣는다."
defined_in: "WDM 취소 안전 큐"
related: ["[[IRP]]"]
status: "draft"
---

## 어떻게 쓰이나

취소 처리와 조율하면서 IRP를 드라이버의 큐에 넣는다.

## 헷갈리는 점

연결 리스트에 직접 노드를 추가하는 동작만으로 같은 취소 규약이 보장되지는 않는다.

## 확인 방법

[Cancel-Safe IRP Queues - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/cancel-safe-irp-queues)에서 `IoCsqInsertIrp` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocsqinsertirp).
