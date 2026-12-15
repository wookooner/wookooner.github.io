---
title: "EvtIoResume"
ko: "요청 처리 재개 알림"
kind: "function"
decl: driver_impl
aliases: []
summary: "전원 관리 큐가 다시 동작할 때 보류했던 요청의 처리를 재개하도록 알린다."
defined_in: "드라이버가 구현 · 함수 형식 EVT_WDF_IO_QUEUE_IO_RESUME (wdfio.h)"
related: ["[[WDF_IO_QUEUE_CONFIG]]"]
status: "draft"
---

## 어떻게 쓰이나

전원 관리 큐가 다시 동작할 때 보류했던 요청의 처리를 재개하도록 알린다.

## 헷갈리는 점

새로 도착한 읽기·쓰기 요청을 전달하는 콜백이 아니다.

## 확인 방법

[_WDF_IO_QUEUE_CONFIG (wdfio.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/ns-wdfio-_wdf_io_queue_config)에서 `EvtIoResume` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/nc-wdfio-evt_wdf_io_queue_io_resume).
