---
title: "NET_BUFFER_LIST.FirstNetBuffer"
ko: "목록의 첫 네트워크 버퍼"
kind: "field"
aliases: []
summary: "현재 목록에 연결된 첫 NET_BUFFER를 가리킨다."
defined_in: "NET_BUFFER_LIST 구조체의 멤버"
related: ["[[NET_BUFFER_LIST]]"]
status: "draft"
---

## 어떻게 쓰이나

현재 목록에 연결된 첫 NET_BUFFER를 가리킨다.

## 헷갈리는 점

다음 NET_BUFFER_LIST로 이동하는 Next와 대상 타입이 다르다.

## 확인 방법

[NET_BUFFER_LIST - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/nbl/ns-nbl-net_buffer_list)에서 구성원 표의 `FirstNetBuffer` 표기를 확인한다.
