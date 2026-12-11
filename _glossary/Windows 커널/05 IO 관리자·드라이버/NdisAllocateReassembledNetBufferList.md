---
title: "NdisAllocateReassembledNetBufferList"
ko: "재조립 버퍼 목록 할당"
kind: "function"
aliases: []
summary: "분리된 네트워크 데이터의 재조립 결과를 나타낼 새 목록을 할당한다."
defined_in: "NDIS 네트워크 API"
related: ["[[NET_BUFFER_LIST]]"]
status: "draft"
---

## 어떻게 쓰이나

분리된 네트워크 데이터의 재조립 결과를 나타낼 새 목록을 할당한다.

## 헷갈리는 점

목록 메타데이터의 수명과 원본 데이터의 수명을 구별한다.

## 확인 방법

[NET_BUFFER_LIST - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/nbl/ns-nbl-net_buffer_list)에서 `NdisAllocateReassembledNetBufferList` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndisallocatereassemblednetbufferlist).
