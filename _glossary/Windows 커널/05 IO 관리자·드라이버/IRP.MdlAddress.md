---
title: "IRP.MdlAddress"
ko: "요청의 MDL 포인터"
kind: "field"
aliases: ["MdlAddress"]
summary: "이 요청의 버퍼를 설명하는 MDL을 참조한다."
defined_in: "IRP 구조체의 멤버"
related: ["[[IRP]]"]
status: "draft"
autolink: false
---

## 어떻게 쓰이나

이 요청의 버퍼를 설명하는 MDL을 참조한다.

## 헷갈리는 점

버퍼의 가상 주소 자체가 아니라 페이지에 대한 기술자를 가리킨다.

## 확인 방법

[_IRP (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp)에서 구성원 표의 `MdlAddress` 표기를 확인한다.
