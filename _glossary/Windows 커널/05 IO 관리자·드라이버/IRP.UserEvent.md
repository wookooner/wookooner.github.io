---
title: "IRP.UserEvent"
ko: "IRP 완료 이벤트 포인터"
kind: "field"
aliases: []
summary: "요청이 완료될 때 신호 상태로 바뀔 수 있는 이벤트 객체를 가리킨다."
defined_in: "IRP 구조체의 멤버"
related: ["[[IRP]]"]
status: "draft"
---

## 어떻게 쓰이나

요청이 완료될 때 신호 상태로 바뀔 수 있는 이벤트 객체를 가리킨다.

## 헷갈리는 점

이벤트 객체의 포인터와 사용자 모드 핸들을 구분한다.

## 확인 방법

[_IRP (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp)에서 구성원 표의 `UserEvent` 표기를 확인한다.
