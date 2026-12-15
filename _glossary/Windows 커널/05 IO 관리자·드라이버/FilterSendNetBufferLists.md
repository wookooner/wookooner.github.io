---
title: "FilterSendNetBufferLists"
ko: "필터 송신 처리"
kind: "function"
decl: driver_impl
aliases: []
summary: "상위 계층의 송신 버퍼 목록을 필터가 전달받는 콜백이다."
defined_in: "드라이버가 구현 · 함수 형식 FILTER_SEND_NET_BUFFER_LISTS (ndis.h)"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

상위 계층의 송신 버퍼 목록을 필터가 전달받는 콜백이다.

## 헷갈리는 점

송신 완료를 되돌려 받는 경로와 구분한다.

## 확인 방법

[_NDIS_FILTER_DRIVER_CHARACTERISTICS (ndis.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_filter_driver_characteristics)에서 `FilterSendNetBufferLists` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-filter_send_net_buffer_lists).
