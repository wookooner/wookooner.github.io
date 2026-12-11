---
title: "NET_BUFFER_LIST.SourceHandle"
ko: "목록을 만든 NDIS 주체"
kind: "field"
aliases: []
summary: "목록을 처음 제공한 주체를 식별하는 NDIS 핸들이다."
defined_in: "NET_BUFFER_LIST 구조체의 멤버"
related: ["[[NET_BUFFER_LIST]]"]
status: "draft"
---

## 어떻게 쓰이나

목록을 처음 제공한 주체를 식별하는 NDIS 핸들이다.

## 헷갈리는 점

송신·수신 패킷의 네트워크 출발지 주소가 아니다.

## 확인 방법

[NET_BUFFER_LIST - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/nbl/ns-nbl-net_buffer_list)에서 구성원 표의 `SourceHandle` 표기를 확인한다.
