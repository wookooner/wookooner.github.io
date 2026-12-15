---
title: "FilterStatus"
ko: "필터 상태 통지"
kind: "function"
decl: driver_impl
aliases: []
summary: "필터가 하위 계층의 상태 변화를 받아 처리하거나 위로 전달한다."
defined_in: "드라이버가 구현 · 함수 형식 FILTER_STATUS (ndis.h)"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

필터가 하위 계층의 상태 변화를 받아 처리하거나 위로 전달한다.

## 헷갈리는 점

각 송신 요청의 개별 완료 콜백과는 용도가 다르다.

## 확인 방법

[_NDIS_FILTER_DRIVER_CHARACTERISTICS (ndis.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_filter_driver_characteristics)에서 `FilterStatus` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-filter_status).
