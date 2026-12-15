---
title: "FilterSendNetBufferListsComplete"
ko: "필터 송신 완료 처리"
kind: "function"
decl: driver_impl
aliases: []
summary: "하위 계층에 보낸 목록의 송신 처리가 끝났음을 NDIS가 알린다."
defined_in: "드라이버가 구현 · 함수 형식 FILTER_SEND_NET_BUFFER_LISTS_COMPLETE (ndis.h)"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

하위 계층에 보낸 목록의 송신 처리가 끝났음을 NDIS가 알린다.

## 헷갈리는 점

패킷이 상대 응용 프로그램에 도달했다는 확인은 아니다.

## 확인 방법

[_NDIS_FILTER_DRIVER_CHARACTERISTICS (ndis.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_filter_driver_characteristics)에서 `FilterSendNetBufferListsComplete` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-filter_send_net_buffer_lists_complete).
