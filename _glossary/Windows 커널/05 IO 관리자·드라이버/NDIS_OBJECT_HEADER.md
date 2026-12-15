---
title: "NDIS_OBJECT_HEADER"
ko: "NDIS 객체 공통 헤더"
kind: "struct"
aliases: []
summary: "NDIS 구조체의 종류, 리비전, 바이트 크기를 전달하는 공통 머리부다."
defined_in: "objectheader.h (ndis.h가 포함)"
related: ["[[NDIS]]"]
status: "draft"
---

## 어떻게 쓰이나

NDIS 구조체의 종류, 리비전, 바이트 크기를 전달하는 공통 머리부다.

## 헷갈리는 점

구조체 리비전과 드라이버 제품 버전은 다른 값이다.

## 확인 방법

[_NDIS_FILTER_DRIVER_CHARACTERISTICS (ndis.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_filter_driver_characteristics)에서 `NDIS_OBJECT_HEADER` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/objectheader/ns-objectheader-ndis_object_header).
