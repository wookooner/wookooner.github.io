---
title: "FilterAttach"
ko: "필터 모듈 연결"
kind: "function"
decl: driver_impl
aliases: []
summary: "필터 인스턴스를 어댑터 스택에 연결할 때 NDIS가 부르는 콜백이다."
defined_in: "드라이버가 구현 · 함수 형식 FILTER_ATTACH (ndis.h)"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

필터 인스턴스를 어댑터 스택에 연결할 때 NDIS가 부르는 콜백이다.

## 헷갈리는 점

드라이버 전체의 DriverEntry와 호출 단위가 다르다.

## 확인 방법

[Filter Module States and Operations - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/filter-module-states-and-operations)에서 `FilterAttach` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-filter_attach).
