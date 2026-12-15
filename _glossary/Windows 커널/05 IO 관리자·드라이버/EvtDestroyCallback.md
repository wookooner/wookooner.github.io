---
title: "EvtDestroyCallback"
ko: "객체 최종 파괴 콜백"
kind: "function"
decl: driver_impl
aliases: []
summary: "객체가 파괴되는 마지막 단계에 실행되는 프레임워크 콜백이다."
defined_in: "드라이버가 구현 · 함수 형식 EVT_WDF_OBJECT_CONTEXT_DESTROY (wdfobject.h)"
related: ["[[WDF_IO_QUEUE_CONFIG]]"]
status: "draft"
---

## 어떻게 쓰이나

객체가 파괴되는 마지막 단계에 실행되는 프레임워크 콜백이다.

## 헷갈리는 점

일반 I/O 완료 알림이나 장치 제거 요청이 아니다.

## 확인 방법

[WdfDriverCreate function (wdfdriver.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfdriver/nf-wdfdriver-wdfdrivercreate)에서 `EvtDestroyCallback` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfobject/nc-wdfobject-evt_wdf_object_context_destroy).
