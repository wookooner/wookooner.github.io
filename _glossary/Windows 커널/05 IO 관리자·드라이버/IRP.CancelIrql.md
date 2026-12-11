---
title: "IRP.CancelIrql"
ko: "취소 잠금 이전 IRQL"
kind: "field"
aliases: []
summary: "취소 스핀 잠금을 획득하기 전의 IRQL을 보관해 취소 경로에서 복구에 사용한다."
defined_in: "IRP 구조체의 멤버"
related: ["[[IRP]]"]
status: "draft"
---

## 어떻게 쓰이나

취소 스핀 잠금을 획득하기 전의 IRQL을 보관해 취소 경로에서 복구에 사용한다.

## 헷갈리는 점

요청이 처음 생성된 스레드의 IRQL로 일반화하지 않는다.

## 확인 방법

[_IRP (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp)에서 구성원 표의 `CancelIrql` 표기를 확인한다.
