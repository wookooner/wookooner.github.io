---
title: "NdisAllocateCloneNetBufferList"
ko: "네트워크 목록 복제"
kind: "function"
aliases: []
summary: "원본의 패킷 데이터를 참조하는 새 버퍼 목록을 만든다."
defined_in: "NDIS 네트워크 API"
related: ["[[NET_BUFFER_LIST]]"]
status: "draft"
---

## 어떻게 쓰이나

원본의 패킷 데이터를 참조하는 새 버퍼 목록을 만든다.

## 헷갈리는 점

새 목록을 만들었다고 페이로드까지 독립 복사된 것은 아니다.

## 확인 방법

[NET_BUFFER_LIST - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/nbl/ns-nbl-net_buffer_list)에서 `NdisAllocateCloneNetBufferList` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndisallocateclonenetbufferlist).
