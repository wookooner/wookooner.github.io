---
title: "EvtDriverDeviceAdd"
ko: "WDF 장치 추가 이벤트"
kind: "function"
decl: driver_impl
aliases: []
summary: "프레임워크가 장치 인스턴스 추가를 알릴 때 호출하는 드라이버 콜백 역할이다."
defined_in: "드라이버가 구현 · 함수 형식 EVT_WDF_DRIVER_DEVICE_ADD (wdfdriver.h)"
related: ["[[WDF_IO_QUEUE_CONFIG]]"]
status: "draft"
---

## 어떻게 쓰이나

프레임워크가 장치 인스턴스 추가를 알릴 때 호출하는 드라이버 콜백 역할이다.

## 헷갈리는 점

EchoEvtDeviceAdd는 이 역할을 구현한 샘플 함수지 모든 드라이버의 심볼 이름이 아니다.

## 확인 방법

[Components of a Simple WDF Driver - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/components-of-a-simple-kmdf-driver)에서 `EvtDriverDeviceAdd` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfdriver/nc-wdfdriver-evt_wdf_driver_device_add).
