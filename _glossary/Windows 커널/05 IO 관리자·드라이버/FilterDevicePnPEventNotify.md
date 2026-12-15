---
title: "FilterDevicePnPEventNotify"
ko: "장치 PnP 이벤트 통지"
kind: "function"
decl: driver_impl
aliases: []
summary: "하위 어댑터의 장치 PnP 이벤트를 필터 모듈에 알린다."
defined_in: "드라이버가 구현 · 함수 형식 FILTER_DEVICE_PNP_EVENT_NOTIFY (ndis.h)"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

하위 어댑터의 장치 PnP 이벤트를 필터 모듈에 알린다.

## 헷갈리는 점

네트워크 계층의 NetPnP 이벤트 콜백과 형식이 다르다.

## 확인 방법

[_NDIS_FILTER_DRIVER_CHARACTERISTICS (ndis.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_filter_driver_characteristics)에서 `FilterDevicePnPEventNotify` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-filter_device_pnp_event_notify).
