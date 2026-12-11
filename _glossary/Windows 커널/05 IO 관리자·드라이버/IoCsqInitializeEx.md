---
title: "IoCsqInitializeEx"
ko: "확장 취소 안전 큐 초기화"
kind: "function"
aliases: []
summary: "삽입 결과를 보고할 수 있는 확장 콜백을 사용해 취소 안전 큐를 구성한다."
defined_in: "WDM 취소 안전 큐"
related: ["[[IRP]]"]
status: "draft"
---

## 어떻게 쓰이나

삽입 결과를 보고할 수 있는 확장 콜백을 사용해 취소 안전 큐를 구성한다.

## 헷갈리는 점

기본 초기화 함수와 삽입 콜백의 호출 규약이 다르다.

## 확인 방법

[Cancel-Safe IRP Queues - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/cancel-safe-irp-queues)에서 `IoCsqInitializeEx` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocsqinitializeex).
