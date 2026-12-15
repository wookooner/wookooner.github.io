---
title: "EvtIoStop"
ko: "요청 처리 중단 알림"
kind: "function"
decl: driver_impl
aliases: []
summary: "전원 관리 큐의 장치가 작동 상태를 벗어날 때 진행 중인 요청을 어떻게 처리할지 드라이버에 알린다."
defined_in: "드라이버가 구현 · 함수 형식 EVT_WDF_IO_QUEUE_IO_STOP (wdfio.h)"
related: ["[[WDF_IO_QUEUE_CONFIG]]"]
status: "draft"
---

## 어떻게 쓰이나

전원 관리 큐의 장치가 작동 상태를 벗어날 때 진행 중인 요청을 어떻게 처리할지 드라이버에 알린다.

## 헷갈리는 점

모든 요청이 이미 취소됐다는 통보는 아니다.

## 확인 방법

[_WDF_IO_QUEUE_CONFIG (wdfio.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/ns-wdfio-_wdf_io_queue_config)에서 `EvtIoStop` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/nc-wdfio-evt_wdf_io_queue_io_stop).
