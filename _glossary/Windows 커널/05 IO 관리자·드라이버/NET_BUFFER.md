---
title: "NET_BUFFER"
ko: "네트워크 버퍼 기술자"
kind: "struct"
aliases: []
summary: "네트워크 데이터가 놓인 MDL 체인 및 유효 데이터 구간을 기술한다."
defined_in: "NDIS 데이터 경로"
related: ["[[NDIS]]"]
status: "draft"
---

## 어떻게 쓰이나

네트워크 데이터가 놓인 MDL 체인 및 유효 데이터 구간을 기술한다.

## 헷갈리는 점

기술자 자체에 패킷의 모든 바이트가 연속해서 들어 있는 것은 아니다.

## 확인 방법

[NET_BUFFER_LIST Structure - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/net-buffer-list-structure)에서 `NET_BUFFER` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/nbl/ns-nbl-net_buffer).
