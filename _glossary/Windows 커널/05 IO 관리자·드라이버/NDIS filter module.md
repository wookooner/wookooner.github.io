---
title: "NDIS filter module"
ko: "NDIS 필터 모듈"
kind: "component"
aliases: []
summary: "특정 하위 어댑터에 연결된 NDIS 필터 드라이버의 인스턴스다."
defined_in: "NDIS 네트워크 스택"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

특정 하위 어댑터에 연결된 NDIS 필터 드라이버의 인스턴스다.

## 헷갈리는 점

드라이버 한 번의 등록으로 어댑터마다 서로 다른 모듈이 생길 수 있다.

## 확인 방법

[NDIS Filter Drivers - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/ndis-filter-drivers)에서 `Filter module` 표기를 확인한다.
