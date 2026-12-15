---
title: "FilterOidRequest"
ko: "필터 OID 요청 처리"
kind: "function"
decl: driver_impl
aliases: []
summary: "어댑터 속성 조회·설정 등의 OID 요청을 필터가 처리하거나 아래로 넘긴다."
defined_in: "드라이버가 구현 · 함수 형식 FILTER_OID_REQUEST (ndis.h)"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

어댑터 속성 조회·설정 등의 OID 요청을 필터가 처리하거나 아래로 넘긴다.

## 헷갈리는 점

일반 패킷 페이로드의 송수신 경로가 아니다.

## 확인 방법

[_NDIS_FILTER_DRIVER_CHARACTERISTICS (ndis.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_filter_driver_characteristics)에서 `FilterOidRequest` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-filter_oid_request).
