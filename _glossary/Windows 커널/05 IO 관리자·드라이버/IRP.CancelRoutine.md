---
title: "IRP.CancelRoutine"
ko: "등록된 IRP 취소 루틴"
kind: "field"
aliases: []
summary: "이 IRP에 대해 설정한 취소 처리 함수의 주소를 보관한다."
defined_in: "IRP 구조체의 멤버"
related: ["[[IRP]]"]
status: "draft"
---

## 어떻게 쓰이나

이 IRP에 대해 설정한 취소 처리 함수의 주소를 보관한다.

## 헷갈리는 점

함수 포인터와 Cancel 불리언 상태는 별개다.

## 확인 방법

[_IRP (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp)에서 구성원 표의 `CancelRoutine` 표기를 확인한다.
