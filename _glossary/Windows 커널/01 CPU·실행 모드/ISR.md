---
title: "ISR"
ko: "인터럽트 서비스 루틴"
kind: "concept"
aliases: ["Interrupt service routine"]
summary: "장치 인터럽트를 받아 즉시 필요한 처리를 수행하는 드라이버 루틴이다."
defined_in: "Windows 커널 실행 문맥"
related: ["[[IRQL]]"]
status: "draft"
---

## 어떻게 쓰이나

장치 인터럽트를 받아 즉시 필요한 처리를 수행하는 드라이버 루틴이다.

## 헷갈리는 점

시간이 오래 걸리는 후속 작업을 미루는 DPC와 시점·실행 수준이 다르다.

## 확인 방법

[Introduction to DPCs - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/introduction-to-dpcs)에서 `ISR` 표기를 확인한다.
