---
title: "IRP.Cancel"
ko: "IRP 취소 표시"
kind: "field"
aliases: []
summary: "해당 IRP에 취소 요청이 있었는지를 나타내는 플래그다."
defined_in: "IRP 구조체의 멤버"
related: ["[[IRP]]"]
status: "draft"
---

## 어떻게 쓰이나

해당 IRP에 취소 요청이 있었는지를 나타내는 플래그다.

## 헷갈리는 점

참이라고 해서 취소 루틴이 이미 완료됐다는 의미는 아니다.

## 확인 방법

[_IRP (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp)에서 구성원 표의 `Cancel` 표기를 확인한다.
