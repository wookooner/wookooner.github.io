---
title: "NET_BUFFER_LIST.ParentNetBufferList"
ko: "부모 네트워크 목록"
kind: "field"
aliases: []
summary: "파생된 목록에서 원본 부모 목록과의 관계를 표현한다."
defined_in: "NET_BUFFER_LIST 구조체의 멤버"
related: ["[[NET_BUFFER_LIST]]"]
status: "draft"
---

## 어떻게 쓰이나

파생된 목록에서 원본 부모 목록과의 관계를 표현한다.

## 헷갈리는 점

송수신 체인의 다음 이웃 목록과는 다른 관계다.

## 확인 방법

[NET_BUFFER_LIST - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/nbl/ns-nbl-net_buffer_list)에서 구성원 표의 `ParentNetBufferList` 표기를 확인한다.
