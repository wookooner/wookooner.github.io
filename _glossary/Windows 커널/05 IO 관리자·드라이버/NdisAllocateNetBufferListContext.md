---
title: "NdisAllocateNetBufferListContext"
ko: "목록 컨텍스트 할당"
kind: "function"
aliases: []
summary: "버퍼 목록에 드라이버가 사용할 추가 컨텍스트 공간을 확보한다."
defined_in: "NDIS 네트워크 API"
related: ["[[NET_BUFFER_LIST]]"]
status: "draft"
---

## 어떻게 쓰이나

버퍼 목록에 드라이버가 사용할 추가 컨텍스트 공간을 확보한다.

## 헷갈리는 점

패킷 본문의 길이를 늘리는 함수가 아니다.

## 확인 방법

[NET_BUFFER_LIST - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/nbl/ns-nbl-net_buffer_list)에서 `NdisAllocateNetBufferListContext` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndisallocatenetbufferlistcontext).
