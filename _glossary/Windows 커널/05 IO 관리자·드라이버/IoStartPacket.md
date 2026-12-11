---
title: "IoStartPacket"
ko: "패킷 기반 I/O 시작 요청"
kind: "function"
aliases: []
summary: "기존 WDM 패킷 큐 모델에서 IRP를 장치 큐에 넣거나 StartIo 처리를 시작한다."
defined_in: "WDM I/O 관리자"
related: ["[[IRP]]"]
status: "draft"
---

## 어떻게 쓰이나

기존 WDM 패킷 큐 모델에서 IRP를 장치 큐에 넣거나 StartIo 처리를 시작한다.

## 헷갈리는 점

네트워크 패킷 송신을 뜻하는 함수가 아니다.

## 확인 방법

[DEVICE_OBJECT (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_object)에서 `IoStartPacket` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iostartpacket).
