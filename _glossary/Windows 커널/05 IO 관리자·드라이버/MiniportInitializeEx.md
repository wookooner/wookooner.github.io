---
title: "MiniportInitializeEx"
ko: "미니포트 어댑터 초기화"
kind: "function"
decl: driver_impl
aliases: []
summary: "미니포트 드라이버가 어댑터 인스턴스의 자원과 특성을 설정하는 콜백이다."
defined_in: "드라이버가 구현 · 함수 형식 MINIPORT_INITIALIZE (ndis.h)"
related: ["[[NET_BUFFER_LIST]]"]
status: "draft"
---

## 어떻게 쓰이나

미니포트 드라이버가 어댑터 인스턴스의 자원과 특성을 설정하는 콜백이다.

## 헷갈리는 점

드라이버 바이너리 전체가 로드될 때 한 번 하는 초기화와 다르다.

## 확인 방법

[NET_BUFFER_LIST - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/nbl/ns-nbl-net_buffer_list)에서 `MiniportInitializeEx` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-miniport_initialize).
