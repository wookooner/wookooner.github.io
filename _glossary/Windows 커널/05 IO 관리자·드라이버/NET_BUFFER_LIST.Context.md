---
title: "NET_BUFFER_LIST.Context"
ko: "네트워크 목록 컨텍스트"
kind: "field"
aliases: []
summary: "해당 목록에 덧붙인 컨텍스트 정보에 접근하는 연결이다."
defined_in: "NET_BUFFER_LIST 구조체의 멤버"
related: ["[[NET_BUFFER_LIST]]"]
status: "draft"
---

## 어떻게 쓰이나

해당 목록에 덧붙인 컨텍스트 정보에 접근하는 연결이다.

## 헷갈리는 점

패킷 페이로드 그 자체가 아니다.

## 확인 방법

[NET_BUFFER_LIST - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/nbl/ns-nbl-net_buffer_list)에서 구성원 표의 `Context` 표기를 확인한다.
