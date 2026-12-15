---
title: "CsqInsertIrpEx"
ko: "드라이버의 확장 삽입 콜백"
kind: "function"
decl: driver_impl
aliases: []
summary: "추가 컨텍스트를 받아 IRP 삽입 여부를 상태 값으로 보고하는 콜백 역할이다."
defined_in: "드라이버가 구현 · 함수 형식 IO_CSQ_INSERT_IRP_EX (wdm.h)"
related: ["[[IO_CSQ_INSERT_IRP_EX]]", "[[IRP]]"]
status: "draft"
edges: ["함수 형식 [[IO_CSQ_INSERT_IRP_EX]]"]
---

## 어떻게 쓰이나

추가 컨텍스트를 받아 IRP 삽입 여부를 상태 값으로 보고하는 콜백 역할이다.

## 헷갈리는 점

기본 CsqInsertIrp와 매개변수 및 반환 규약이 다르다.

## 확인 방법

[Cancel-Safe IRP Queues - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/cancel-safe-irp-queues)에서 `CsqInsertIrpEx` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nc-wdm-io_csq_insert_irp_ex).
