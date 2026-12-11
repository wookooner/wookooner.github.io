---
title: "NDIS protocol driver"
ko: "NDIS 프로토콜 드라이버"
kind: "component"
aliases: []
summary: "NDIS 바인딩을 통해 하위 어댑터와 통신하며 상위 프로토콜의 송수신을 담당한다."
defined_in: "NDIS 네트워크 스택"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

NDIS 바인딩을 통해 하위 어댑터와 통신하며 상위 프로토콜의 송수신을 담당한다.

## 헷갈리는 점

물리 어댑터를 구동하는 미니포트와는 스택에서의 위치가 다르다.

## 확인 방법

[NET_BUFFER_LIST Structure - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/net-buffer-list-structure)에서 `Protocol driver` 표기를 확인한다.
