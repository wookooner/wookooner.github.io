---
title: "FilterCancelDirectOidRequest"
ko: "직접 OID 요청 취소"
kind: "function"
decl: driver_impl
aliases: []
summary: "직접 OID 경로에서 진행 중인 요청의 취소를 처리한다."
defined_in: "드라이버가 구현 · 함수 형식 FILTER_CANCEL_DIRECT_OID_REQUEST (ndis.h)"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

직접 OID 경로에서 진행 중인 요청의 취소를 처리한다.

## 헷갈리는 점

취소 대상의 식별자와 요청 데이터의 포인터는 같은 개념이 아니다.

## 확인 방법

[_NDIS_FILTER_DRIVER_CHARACTERISTICS (ndis.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_filter_driver_characteristics)에서 `FilterCancelDirectOidRequest` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-filter_cancel_direct_oid_request).
