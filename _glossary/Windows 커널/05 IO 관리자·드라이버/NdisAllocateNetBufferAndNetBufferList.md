---
title: "NdisAllocateNetBufferAndNetBufferList"
ko: "목록과 버퍼 동시 할당"
kind: "function"
aliases: []
summary: "버퍼 목록과 첫 NET_BUFFER를 한 작업으로 얻는다."
defined_in: "NDIS 네트워크 API"
related: ["[[NET_BUFFER_LIST]]"]
status: "draft"
---

## 어떻게 쓰이나

버퍼 목록과 첫 NET_BUFFER를 한 작업으로 얻는다.

## 헷갈리는 점

전달하는 MDL의 유효 데이터 구간은 별도로 정한다.

## 확인 방법

[NET_BUFFER_LIST - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/nbl/ns-nbl-net_buffer_list)에서 `NdisAllocateNetBufferAndNetBufferList` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndisallocatenetbufferandnetbufferlist).
