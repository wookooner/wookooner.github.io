---
title: "FilterDirectOidRequest"
ko: "직접 OID 요청 처리"
kind: "function"
decl: driver_impl
aliases: []
summary: "NDIS의 직접 OID 요청 경로를 통해 전달된 제어 요청을 처리한다."
defined_in: "드라이버가 구현 · 함수 형식 FILTER_DIRECT_OID_REQUEST (ndis.h)"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

NDIS의 직접 OID 요청 경로를 통해 전달된 제어 요청을 처리한다.

## 헷갈리는 점

일반 OID 경로와 콜백이 분리돼 있다.

## 확인 방법

[_NDIS_FILTER_DRIVER_CHARACTERISTICS (ndis.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_filter_driver_characteristics)에서 `FilterDirectOidRequest` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-filter_direct_oid_request).
