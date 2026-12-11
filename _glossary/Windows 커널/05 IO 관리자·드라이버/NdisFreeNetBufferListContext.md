---
title: "NdisFreeNetBufferListContext"
ko: "목록 컨텍스트 반환"
kind: "function"
aliases: []
summary: "기존 NET_BUFFER_LIST에서 할당받았던 컨텍스트 공간을 반환한다."
defined_in: "NDIS 네트워크 API"
related: ["[[NET_BUFFER_LIST]]"]
status: "draft"
---

## 어떻게 쓰이나

기존 NET_BUFFER_LIST에서 할당받았던 컨텍스트 공간을 반환한다.

## 헷갈리는 점

목록 자체를 해제하는 것과 다르다.

## 확인 방법

[NET_BUFFER_LIST - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/nbl/ns-nbl-net_buffer_list)에서 `NdisFreeNetBufferListContext` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndisfreenetbufferlistcontext).
