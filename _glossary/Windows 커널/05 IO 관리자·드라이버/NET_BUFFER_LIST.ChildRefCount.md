---
title: "NET_BUFFER_LIST.ChildRefCount"
ko: "자식 목록 참조 수"
kind: "field"
aliases: []
summary: "이 목록에서 파생된 자식 목록과 관련된 참조 수를 나타낸다."
defined_in: "NET_BUFFER_LIST 구조체의 멤버"
related: ["[[NET_BUFFER_LIST]]"]
status: "draft"
---

## 어떻게 쓰이나

이 목록에서 파생된 자식 목록과 관련된 참조 수를 나타낸다.

## 헷갈리는 점

목록에 든 패킷이나 바이트 수를 세지 않는다.

## 확인 방법

[NET_BUFFER_LIST - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/nbl/ns-nbl-net_buffer_list)에서 구성원 표의 `ChildRefCount` 표기를 확인한다.
