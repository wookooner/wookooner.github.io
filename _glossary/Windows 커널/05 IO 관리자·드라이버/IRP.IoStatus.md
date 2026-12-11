---
title: "IRP.IoStatus"
ko: "요청 완료 상태 블록"
kind: "field"
aliases: ["IoStatus"]
summary: "요청의 NTSTATUS 및 작업별 추가 결과를 함께 담는다."
defined_in: "IRP 구조체의 멤버"
related: ["[[IRP]]"]
status: "draft"
autolink: false
---

## 어떻게 쓰이나

요청의 NTSTATUS 및 작업별 추가 결과를 함께 담는다.

## 헷갈리는 점

Information의 단위나 의미는 요청 종류에 따라 다를 수 있다.

## 확인 방법

[_IRP (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp)에서 구성원 표의 `IoStatus` 표기를 확인한다.
