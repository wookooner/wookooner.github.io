---
title: "NdisFSendNetBufferLists"
ko: "필터에서 송신 전달"
kind: "function"
aliases: []
summary: "필터 모듈이 버퍼 목록을 아래쪽 NDIS 경로로 송신한다."
defined_in: "NDIS 네트워크 API"
related: ["[[NET_BUFFER_LIST]]"]
status: "draft"
---

## 어떻게 쓰이나

필터 모듈이 버퍼 목록을 아래쪽 NDIS 경로로 송신한다.

## 헷갈리는 점

필터가 송신 요청을 받는 콜백과 방향이 다르다.

## 확인 방법

[NET_BUFFER_LIST - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/nbl/ns-nbl-net_buffer_list)에서 `NdisFSendNetBufferLists` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndisfsendnetbufferlists).
