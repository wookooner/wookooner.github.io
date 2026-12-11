---
title: "WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE"
ko: "기본 큐 설정 초기화"
kind: "constant"
aliases: []
summary: "큐 설정을 초기화하고 이 큐가 장치의 기본 큐가 되도록 표시한다."
defined_in: "WDF 큐 초기화"
related: ["[[WDF_IO_QUEUE_CONFIG]]"]
status: "draft"
---

## 어떻게 쓰이나

큐 설정을 초기화하고 이 큐가 장치의 기본 큐가 되도록 표시한다.

## 헷갈리는 점

큐 객체의 생성은 WdfIoQueueCreate가 담당한다.

## 확인 방법

[_WDF_IO_QUEUE_CONFIG (wdfio.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/ns-wdfio-_wdf_io_queue_config)에서 `WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/nf-wdfio-wdf_io_queue_config_init_default_queue).
