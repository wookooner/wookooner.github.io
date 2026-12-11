---
title: "NdisAllocateNetBufferList"
ko: "네트워크 버퍼 목록 할당"
kind: "function"
aliases: []
summary: "지정된 풀에서 NET_BUFFER_LIST 한 개를 할당한다."
defined_in: "NDIS 네트워크 API"
related: ["[[NET_BUFFER_LIST]]"]
status: "draft"
---

## 어떻게 쓰이나

지정된 풀에서 NET_BUFFER_LIST 한 개를 할당한다.

## 헷갈리는 점

목록 할당만으로 실제 데이터가 채워지지 않는다.

## 확인 방법

[NET_BUFFER_LIST - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/nbl/ns-nbl-net_buffer_list)에서 `NdisAllocateNetBufferList` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndisallocatenetbufferlist).
