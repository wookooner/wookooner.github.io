---
title: "CsqInsertIrp"
ko: "드라이버 큐 삽입 콜백"
kind: "function"
aliases: []
summary: "CSQ가 넘긴 IRP를 드라이버의 큐 자료구조에 연결한다."
defined_in: "WDM 취소 안전 큐"
related: ["[[IRP]]"]
status: "draft"
---

## 어떻게 쓰이나

CSQ가 넘긴 IRP를 드라이버의 큐 자료구조에 연결한다.

## 헷갈리는 점

드라이버가 외부에서 사용하는 IoCsqInsertIrp의 구현 전체가 아니다.

## 확인 방법

[Cancel-Safe IRP Queues - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/cancel-safe-irp-queues)에서 `CsqInsertIrp` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nc-wdm-io_csq_insert_irp).
