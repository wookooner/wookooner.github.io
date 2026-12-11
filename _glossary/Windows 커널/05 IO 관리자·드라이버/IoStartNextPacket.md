---
title: "IoStartNextPacket"
ko: "다음 장치 큐 요청 시작"
kind: "function"
aliases: []
summary: "기본 장치 큐에서 다음 IRP 처리를 진행하도록 I/O 관리자에 알린다."
defined_in: "WDM I/O 관리자"
related: ["[[IRP]]"]
status: "draft"
---

## 어떻게 쓰이나

기본 장치 큐에서 다음 IRP 처리를 진행하도록 I/O 관리자에 알린다.

## 헷갈리는 점

KMDF 순차 큐의 디스패치와 다른 모델이다.

## 확인 방법

[DEVICE_OBJECT (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_object)에서 `IoStartNextPacket` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iostartnextpacket).
