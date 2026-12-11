---
title: "NdisMSendNetBufferListsComplete"
ko: "미니포트 송신 완료 보고"
kind: "function"
aliases: []
summary: "미니포트가 앞서 받은 송신 목록을 완료했다고 NDIS에 보고한다."
defined_in: "NDIS 네트워크 API"
related: ["[[NET_BUFFER_LIST]]"]
status: "draft"
---

## 어떻게 쓰이나

미니포트가 앞서 받은 송신 목록을 완료했다고 NDIS에 보고한다.

## 헷갈리는 점

미니포트가 새 패킷을 보내 달라고 요청하는 함수가 아니다.

## 확인 방법

[NET_BUFFER_LIST - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/nbl/ns-nbl-net_buffer_list)에서 `NdisMSendNetBufferListsComplete` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndismsendnetbufferlistscomplete).
