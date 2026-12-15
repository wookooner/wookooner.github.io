---
title: "FilterCancelSendNetBufferLists"
ko: "필터 송신 취소 알림"
kind: "function"
decl: driver_impl
aliases: []
summary: "취소 식별자에 해당하는 미완료 송신을 취소하도록 NDIS가 통지한다."
defined_in: "드라이버가 구현 · 함수 형식 FILTER_CANCEL_SEND_NET_BUFFER_LISTS (ndis.h)"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

취소 식별자에 해당하는 미완료 송신을 취소하도록 NDIS가 통지한다.

## 헷갈리는 점

대상은 송신이며 OID 제어 요청의 취소 경로가 아니다.

## 확인 방법

[_NDIS_FILTER_DRIVER_CHARACTERISTICS (ndis.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_filter_driver_characteristics)에서 `FilterCancelSendNetBufferLists` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-filter_cancel_send_net_buffer_lists).
