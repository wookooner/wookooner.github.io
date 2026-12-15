---
title: "FilterDetach"
ko: "필터 모듈 분리"
kind: "function"
decl: driver_impl
aliases: []
summary: "어댑터에서 필터 모듈이 떨어질 때 그 모듈의 자원을 정리한다."
defined_in: "드라이버가 구현 · 함수 형식 FILTER_DETACH (ndis.h)"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

어댑터에서 필터 모듈이 떨어질 때 그 모듈의 자원을 정리한다.

## 헷갈리는 점

한 모듈을 분리한다고 드라이버 전체가 언로드되는 것은 아니다.

## 확인 방법

[Filter Module States and Operations - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/filter-module-states-and-operations)에서 `FilterDetach` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-filter_detach).
