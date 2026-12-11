---
title: "NdisAllocateFragmentNetBufferList"
ko: "분할 버퍼 목록 할당"
kind: "function"
aliases: []
summary: "기존 네트워크 데이터를 분할된 단위로 나타낼 버퍼 목록을 만든다."
defined_in: "NDIS 네트워크 API"
related: ["[[NET_BUFFER_LIST]]"]
status: "draft"
---

## 어떻게 쓰이나

기존 네트워크 데이터를 분할된 단위로 나타낼 버퍼 목록을 만든다.

## 헷갈리는 점

IP 단편을 실제로 송신하는 호출과 동의어가 아니다.

## 확인 방법

[NET_BUFFER_LIST - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/nbl/ns-nbl-net_buffer_list)에서 `NdisAllocateFragmentNetBufferList` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndisallocatefragmentnetbufferlist).
