---
title: "ProtocolBindAdapterEx"
ko: "프로토콜의 어댑터 바인딩"
kind: "function"
decl: driver_impl
aliases: []
summary: "NDIS 프로토콜 드라이버가 어댑터와의 바인딩을 구성할 기회를 받는다."
defined_in: "드라이버가 구현 · 함수 형식 PROTOCOL_BIND_ADAPTER_EX (ndis.h)"
related: ["[[NET_BUFFER_LIST]]"]
status: "draft"
---

## 어떻게 쓰이나

NDIS 프로토콜 드라이버가 어댑터와의 바인딩을 구성할 기회를 받는다.

## 헷갈리는 점

필터 모듈이 연결될 때의 FilterAttach와 역할이 다르다.

## 확인 방법

[NET_BUFFER_LIST - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/nbl/ns-nbl-net_buffer_list)에서 `ProtocolBindAdapterEx` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-protocol_bind_adapter_ex).
