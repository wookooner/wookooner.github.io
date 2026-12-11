---
title: "IoCsqInsertIrpEx"
ko: "확장 큐에 요청 삽입"
kind: "function"
aliases: []
summary: "삽입 컨텍스트와 확장 콜백을 사용해 큐에 IRP를 넣고 결과를 반환한다."
defined_in: "WDM 취소 안전 큐"
related: ["[[IRP]]"]
status: "draft"
---

## 어떻게 쓰이나

삽입 컨텍스트와 확장 콜백을 사용해 큐에 IRP를 넣고 결과를 반환한다.

## 헷갈리는 점

삽입 성공 여부와 실제 I/O 처리 완료를 구분한다.

## 확인 방법

[Cancel-Safe IRP Queues - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/cancel-safe-irp-queues)에서 `IoCsqInsertIrpEx` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocsqinsertirpex).
