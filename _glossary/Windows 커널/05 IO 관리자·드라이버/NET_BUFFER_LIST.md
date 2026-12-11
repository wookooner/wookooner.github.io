---
title: "NET_BUFFER_LIST"
ko: "네트워크 버퍼 목록"
kind: "struct"
aliases: []
summary: "여러 NET_BUFFER를 하나의 단위로 전달하면서 상태와 부가 정보를 함께 보관한다."
defined_in: "NDIS 데이터 경로"
related: ["[[NDIS]]"]
status: "draft"
---

## 어떻게 쓰이나

여러 NET_BUFFER를 하나의 단위로 전달하면서 상태와 부가 정보를 함께 보관한다.

## 헷갈리는 점

다음 목록으로 가는 연결과 목록 안의 첫 버퍼로 가는 연결을 구분한다.

## 확인 방법

[NET_BUFFER_LIST Structure - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/net-buffer-list-structure)에서 `NET_BUFFER_LIST` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/nbl/ns-nbl-net_buffer_list).
