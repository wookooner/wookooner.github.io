---
title: "IoMarkIrpPending"
ko: "IRP 보류 표시"
kind: "function"
aliases: []
summary: "요청 처리가 호출자가 돌아간 뒤에도 계속됨을 I/O 관리 규약에 맞춰 표시한다."
defined_in: "WDM I/O 관리자"
related: ["[[IRP]]"]
status: "draft"
---

## 어떻게 쓰이나

요청 처리가 호출자가 돌아간 뒤에도 계속됨을 I/O 관리 규약에 맞춰 표시한다.

## 헷갈리는 점

보류 표시는 요청의 완료가 아니다.

## 확인 방법

[_IRP (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp)에서 `IoMarkIrpPending` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iomarkirppending).
