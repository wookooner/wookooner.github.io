---
title: "FilterSynchronousOidRequest"
ko: "동기 OID 요청 처리"
kind: "function"
decl: driver_impl
aliases: []
summary: "동기 OID 경로에 제시된 요청을 필터가 처리한다."
defined_in: "드라이버가 구현 · 함수 형식 FILTER_SYNCHRONOUS_OID_REQUEST (ndis.h)"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

동기 OID 경로에 제시된 요청을 필터가 처리한다.

## 헷갈리는 점

해당 콜백의 지원 여부를 NDIS 구조체 리비전과 함께 확인한다.

## 확인 방법

[_NDIS_FILTER_DRIVER_CHARACTERISTICS (ndis.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_filter_driver_characteristics)에서 `FilterSynchronousOidRequest` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-filter_synchronous_oid_request).
