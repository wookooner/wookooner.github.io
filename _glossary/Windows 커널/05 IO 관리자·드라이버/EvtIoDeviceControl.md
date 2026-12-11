---
title: "EvtIoDeviceControl"
ko: "장치 제어 요청 콜백"
kind: "function"
aliases: ["EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL"]
summary: "프레임워크가 큐에 전달한 장치 제어 요청을 처리하는 드라이버 콜백 역할이다."
defined_in: "wdfio.h"
related: ["[[IOCTL]]", "[[WDF_IO_QUEUE_CONFIG]]"]
status: "draft"
---

## 어떻게 쓰이나

드라이버는 큐 설정의 EvtIoDeviceControl 필드에 자체 구현 함수의 주소를 넣는다.

## 헷갈리는 점

이 이름의 함수를 프레임워크에서 찾아 직접 호출하는 방식이 아니다. 구현 심볼 이름은 샘플마다 다를 수 있다.

## 확인 방법

콜백 등록부에서 구현으로 이동해 제어 코드별 처리를 비교한다. [원문 확인](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/nc-wdfio-evt_wdf_io_queue_io_device_control)
