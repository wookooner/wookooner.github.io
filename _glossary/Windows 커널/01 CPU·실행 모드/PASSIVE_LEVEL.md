---
title: "PASSIVE_LEVEL"
ko: "수동 실행 수준"
kind: "constant"
aliases: []
summary: "일반 스레드 코드가 실행되는 가장 낮은 IRQL이다."
defined_in: "Windows 인터럽트 요청 수준"
related: ["[[IRQL]]"]
status: "draft"
---

## 어떻게 쓰이나

일반 스레드 코드가 실행되는 가장 낮은 IRQL이다.

## 헷갈리는 점

IRQL이 낮다고 모든 객체에 대한 접근 권한이 생기지는 않는다.

## 확인 방법

[WdfDriverCreate function (wdfdriver.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfdriver/nf-wdfdriver-wdfdrivercreate)에서 `PASSIVE_LEVEL` 표기를 확인한다.
