---
title: "FilterDirectOidRequestComplete"
ko: "직접 OID 완료 알림"
kind: "function"
decl: driver_impl
aliases: []
summary: "직접 OID 요청 경로에서 완료된 요청의 상태를 필터에 돌려준다."
defined_in: "드라이버가 구현 · 함수 형식 FILTER_DIRECT_OID_REQUEST_COMPLETE (ndis.h)"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

직접 OID 요청 경로에서 완료된 요청의 상태를 필터에 돌려준다.

## 헷갈리는 점

이 콜백을 일반 OID 완료 콜백 자리에 등록하지 않는다.

## 확인 방법

[_NDIS_FILTER_DRIVER_CHARACTERISTICS (ndis.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_filter_driver_characteristics)에서 `FilterDirectOidRequestComplete` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-filter_direct_oid_request_complete).
