---
title: "NET_BUFFER_LIST.NblFlags"
ko: "목록 수준의 NDIS 플래그"
kind: "field"
aliases: []
summary: "NDIS 및 드라이버 사이에서 목록에 대한 속성 정보를 전달한다."
defined_in: "NET_BUFFER_LIST 구조체의 멤버"
related: ["[[NET_BUFFER_LIST]]"]
status: "draft"
---

## 어떻게 쓰이나

NDIS 및 드라이버 사이에서 목록에 대한 속성 정보를 전달한다.

## 헷갈리는 점

Flags 및 개별 프로토콜 헤더의 비트와 별개다.

## 확인 방법

[NET_BUFFER_LIST - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/nbl/ns-nbl-net_buffer_list)에서 구성원 표의 `NblFlags` 표기를 확인한다.
