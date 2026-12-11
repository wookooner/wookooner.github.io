---
title: "IRP.PendingReturned"
ko: "하위 드라이버의 보류 표시"
kind: "field"
aliases: []
summary: "IRP의 완료 경로에서 하위 계층이 보류를 표시했음을 전달한다."
defined_in: "IRP 구조체의 멤버"
related: ["[[IRP]]"]
status: "draft"
---

## 어떻게 쓰이나

IRP의 완료 경로에서 하위 계층이 보류를 표시했음을 전달한다.

## 헷갈리는 점

최종 완료 상태 코드 자체가 아니다.

## 확인 방법

[_IRP (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp)에서 구성원 표의 `PendingReturned` 표기를 확인한다.
