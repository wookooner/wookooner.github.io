---
title: "EvtIoInternalDeviceControl"
ko: "내부 장치 제어 콜백"
kind: "function"
decl: driver_impl
aliases: []
summary: "다른 커널 드라이버가 보낸 내부 장치 제어 요청을 큐에서 받는다."
defined_in: "드라이버가 구현 · 함수 형식 EVT_WDF_IO_QUEUE_IO_INTERNAL_DEVICE_CONTROL (wdfio.h)"
related: ["[[WDF_IO_QUEUE_CONFIG]]"]
status: "draft"
---

## 어떻게 쓰이나

다른 커널 드라이버가 보낸 내부 장치 제어 요청을 큐에서 받는다.

## 헷갈리는 점

사용자 앱의 일반 장치 제어 요청을 받는 EvtIoDeviceControl과 구분한다.

## 확인 방법

[_WDF_IO_QUEUE_CONFIG (wdfio.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/ns-wdfio-_wdf_io_queue_config)에서 `EvtIoInternalDeviceControl` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/nc-wdfio-evt_wdf_io_queue_io_internal_device_control).
