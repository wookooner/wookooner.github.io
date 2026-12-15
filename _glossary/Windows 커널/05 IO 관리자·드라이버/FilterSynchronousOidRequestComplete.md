---
title: "FilterSynchronousOidRequestComplete"
ko: "동기 OID 완료 처리"
kind: "function"
decl: driver_impl
aliases: []
summary: "동기 OID 요청이 하위 계층을 거쳐 완료되는 과정에 필터가 참여한다."
defined_in: "드라이버가 구현 · 함수 형식 FILTER_SYNCHRONOUS_OID_REQUEST_COMPLETE (ndis.h)"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

동기 OID 요청이 하위 계층을 거쳐 완료되는 과정에 필터가 참여한다.

## 헷갈리는 점

일반 비동기 OID 완료 처리와 같은 이름으로 합치지 않는다.

## 확인 방법

[_NDIS_FILTER_DRIVER_CHARACTERISTICS (ndis.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_filter_driver_characteristics)에서 `FilterSynchronousOidRequestComplete` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-filter_synchronous_oid_request_complete).
