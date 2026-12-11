---
title: "WDF_IO_QUEUE_CONFIG_INIT"
ko: "일반 큐 설정 초기화"
kind: "constant"
aliases: []
summary: "WDF_IO_QUEUE_CONFIG를 초기화하고 요청 전달 방식을 지정한다."
defined_in: "WDF 큐 초기화"
related: ["[[WDF_IO_QUEUE_CONFIG]]"]
status: "draft"
---

## 어떻게 쓰이나

WDF_IO_QUEUE_CONFIG를 초기화하고 요청 전달 방식을 지정한다.

## 헷갈리는 점

기본 큐로 지정하려는 경우에는 전용 초기화 매크로와 구분한다.

## 확인 방법

[_WDF_IO_QUEUE_CONFIG (wdfio.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/ns-wdfio-_wdf_io_queue_config)에서 `WDF_IO_QUEUE_CONFIG_INIT` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/nf-wdfio-wdf_io_queue_config_init).
