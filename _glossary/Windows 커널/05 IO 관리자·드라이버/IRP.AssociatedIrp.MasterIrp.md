---
title: "IRP.AssociatedIrp.MasterIrp"
ko: "연관 요청의 상위 IRP"
kind: "field"
aliases: []
summary: "연관 IRP인 경우 이 요청이 파생된 마스터 IRP를 가리킨다."
defined_in: "IRP 구조체의 멤버"
related: ["[[IRP]]"]
status: "draft"
---

## 어떻게 쓰이나

연관 IRP인 경우 이 요청이 파생된 마스터 IRP를 가리킨다.

## 헷갈리는 점

같은 공용체에 있는 SystemBuffer와 동시에 유효하다고 해석하면 안 된다.

## 확인 방법

[_IRP (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp)에서 구성원 표의 `AssociatedIrp.MasterIrp` 표기를 확인한다.
