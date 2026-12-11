---
title: "NET_BUFFER_LIST_CONTEXT"
ko: "버퍼 목록 부가 컨텍스트"
kind: "struct"
aliases: []
summary: "드라이버가 버퍼 목록과 함께 전달할 자체 상태를 보관하는 컨텍스트다."
defined_in: "NDIS 데이터 경로"
related: ["[[NDIS]]"]
status: "draft"
---

## 어떻게 쓰이나

드라이버가 버퍼 목록과 함께 전달할 자체 상태를 보관하는 컨텍스트다.

## 헷갈리는 점

실제 송수신 페이로드를 담는 데이터 버퍼와 구분한다.

## 확인 방법

[NET_BUFFER_LIST Structure - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/net-buffer-list-structure)에서 `NET_BUFFER_LIST_CONTEXT` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/nbl/ns-nbl-net_buffer_list_context).
