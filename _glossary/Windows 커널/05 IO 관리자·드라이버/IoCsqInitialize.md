---
title: "IoCsqInitialize"
ko: "취소 안전 큐 초기화"
kind: "function"
aliases: []
summary: "드라이버가 제공하는 삽입·제거·잠금·취소 완료 콜백을 IO_CSQ와 연결한다."
defined_in: "WDM 취소 안전 큐"
related: ["[[IRP]]"]
status: "draft"
---

## 어떻게 쓰이나

드라이버가 제공하는 삽입·제거·잠금·취소 완료 콜백을 IO_CSQ와 연결한다.

## 헷갈리는 점

초기화했다고 특정 IRP가 큐에 들어가지는 않는다.

## 확인 방법

[Cancel-Safe IRP Queues - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/cancel-safe-irp-queues)에서 `IoCsqInitialize` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocsqinitialize).
