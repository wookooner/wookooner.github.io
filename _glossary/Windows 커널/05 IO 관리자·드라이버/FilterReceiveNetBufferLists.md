---
title: "FilterReceiveNetBufferLists"
ko: "필터 수신 통지"
kind: "function"
decl: driver_impl
aliases: []
summary: "하위 계층에서 올라온 수신 버퍼 목록을 필터에 제시한다."
defined_in: "드라이버가 구현 · 함수 형식 FILTER_RECEIVE_NET_BUFFER_LISTS (ndis.h)"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

하위 계층에서 올라온 수신 버퍼 목록을 필터에 제시한다.

## 헷갈리는 점

수신 통지와 버퍼 소유권의 최종 반환은 같은 사건이 아니다.

## 확인 방법

[_NDIS_FILTER_DRIVER_CHARACTERISTICS (ndis.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_filter_driver_characteristics)에서 `FilterReceiveNetBufferLists` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-filter_receive_net_buffer_lists).
