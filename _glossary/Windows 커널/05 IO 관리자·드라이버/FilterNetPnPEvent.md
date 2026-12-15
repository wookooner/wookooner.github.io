---
title: "FilterNetPnPEvent"
ko: "네트워크 PnP 이벤트 처리"
kind: "function"
decl: driver_impl
aliases: []
summary: "필터가 네트워크 플러그 앤 플레이 또는 전원 이벤트를 처리하도록 한다."
defined_in: "드라이버가 구현 · 함수 형식 FILTER_NET_PNP_EVENT (ndis.h)"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

필터가 네트워크 플러그 앤 플레이 또는 전원 이벤트를 처리하도록 한다.

## 헷갈리는 점

송수신 데이터 통지가 아니다.

## 확인 방법

[_NDIS_FILTER_DRIVER_CHARACTERISTICS (ndis.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_filter_driver_characteristics)에서 `FilterNetPnPEvent` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-filter_net_pnp_event).
