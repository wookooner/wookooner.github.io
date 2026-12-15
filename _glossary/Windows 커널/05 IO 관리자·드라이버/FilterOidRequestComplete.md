---
title: "FilterOidRequestComplete"
ko: "필터 OID 완료 알림"
kind: "function"
decl: driver_impl
aliases: []
summary: "하위 계층에서 비동기로 처리한 OID 요청의 완료 상태를 받는다."
defined_in: "드라이버가 구현 · 함수 형식 FILTER_OID_REQUEST_COMPLETE (ndis.h)"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

하위 계층에서 비동기로 처리한 OID 요청의 완료 상태를 받는다.

## 헷갈리는 점

요청을 발행한 시점의 반환값과 나중의 완료 상태를 구별한다.

## 확인 방법

[_NDIS_FILTER_DRIVER_CHARACTERISTICS (ndis.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_filter_driver_characteristics)에서 `FilterOidRequestComplete` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-filter_oid_request_complete).
