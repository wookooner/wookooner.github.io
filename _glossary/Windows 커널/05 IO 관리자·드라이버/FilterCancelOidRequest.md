---
title: "FilterCancelOidRequest"
ko: "필터 OID 취소 알림"
kind: "function"
decl: driver_impl
aliases: []
summary: "아직 끝나지 않은 OID 요청의 취소 요청을 필터에서 처리한다."
defined_in: "드라이버가 구현 · 함수 형식 FILTER_CANCEL_OID_REQUEST (ndis.h)"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

아직 끝나지 않은 OID 요청의 취소 요청을 필터에서 처리한다.

## 헷갈리는 점

취소 요청을 받았다고 바로 완료 상태가 확정되는 것은 아니다.

## 확인 방법

[_NDIS_FILTER_DRIVER_CHARACTERISTICS (ndis.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_filter_driver_characteristics)에서 `FilterCancelOidRequest` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-filter_cancel_oid_request).
