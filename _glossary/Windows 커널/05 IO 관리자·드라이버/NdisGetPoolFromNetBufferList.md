---
title: "NdisGetPoolFromNetBufferList"
ko: "목록의 할당 풀 조회"
kind: "function"
aliases: []
summary: "버퍼 목록이 할당된 NDIS 풀의 핸들을 조회한다."
defined_in: "NDIS 네트워크 API"
related: ["[[NET_BUFFER_LIST]]"]
status: "draft"
---

## 어떻게 쓰이나

버퍼 목록이 할당된 NDIS 풀의 핸들을 조회한다.

## 헷갈리는 점

버퍼에 대응하는 물리적 네트워크 어댑터 조회가 아니다.

## 확인 방법

[NET_BUFFER_LIST - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/nbl/ns-nbl-net_buffer_list)에서 `NdisGetPoolFromNetBufferList` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndisgetpoolfromnetbufferlist).
