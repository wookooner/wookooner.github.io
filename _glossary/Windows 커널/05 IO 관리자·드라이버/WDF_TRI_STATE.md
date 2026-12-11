---
title: "WDF_TRI_STATE"
ko: "프레임워크 3상태 값"
kind: "type"
aliases: []
summary: "참·거짓 외에 프레임워크의 기본 선택을 요청할 수 있는 형식이다."
defined_in: "WDF 큐 설정"
related: ["[[WDF_IO_QUEUE_CONFIG]]"]
status: "draft"
---

## 어떻게 쓰이나

참·거짓 외에 프레임워크의 기본 선택을 요청할 수 있는 형식이다.

## 헷갈리는 점

WdfUseDefault는 단순히 거짓을 다른 이름으로 부른 것이 아니다.

## 확인 방법

[_WDF_IO_QUEUE_CONFIG (wdfio.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/ns-wdfio-_wdf_io_queue_config)에서 `WDF_TRI_STATE` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdftypes/ne-wdftypes-_wdf_tri_state).
