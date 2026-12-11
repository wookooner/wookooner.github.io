---
title: "DISPATCH_LEVEL"
ko: "디스패치 실행 수준"
kind: "constant"
aliases: []
summary: "일반적인 DPC 등이 실행되는 소프트웨어 IRQL이다."
defined_in: "Windows 인터럽트 요청 수준"
related: ["[[IRQL]]"]
status: "draft"
---

## 어떻게 쓰이나

일반적인 DPC 등이 실행되는 소프트웨어 IRQL이다.

## 헷갈리는 점

일반 스레드 코드처럼 페이지 폴트나 블로킹 대기를 허용한다고 가정하면 안 된다.

## 확인 방법

[Introduction to DPCs - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/introduction-to-dpcs)에서 `DISPATCH_LEVEL` 표기를 확인한다.
