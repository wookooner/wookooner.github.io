---
title: "FilterReturnNetBufferLists"
ko: "수신 목록 반환 콜백"
kind: "function"
decl: driver_impl
aliases: []
summary: "위로 올렸던 수신 목록을 상위 계층이 다 쓴 뒤 필터에 돌려준다."
defined_in: "드라이버가 구현 · 함수 형식 FILTER_RETURN_NET_BUFFER_LISTS (ndis.h)"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

위로 올렸던 수신 목록을 상위 계층이 다 쓴 뒤 필터에 돌려준다.

## 헷갈리는 점

송신 완료 콜백과 방향이 반대다.

## 확인 방법

[_NDIS_FILTER_DRIVER_CHARACTERISTICS (ndis.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_filter_driver_characteristics)에서 `FilterReturnNetBufferLists` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-filter_return_net_buffer_lists).
