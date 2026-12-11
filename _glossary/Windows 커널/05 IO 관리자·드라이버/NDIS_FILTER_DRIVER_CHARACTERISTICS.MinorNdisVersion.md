---
title: "NDIS_FILTER_DRIVER_CHARACTERISTICS.MinorNdisVersion"
ko: "대상 NDIS 부 버전"
kind: "field"
aliases: []
summary: "필터가 사용하는 NDIS 인터페이스의 부 버전을 나타낸다."
defined_in: "NDIS_FILTER_DRIVER_CHARACTERISTICS 구조체의 멤버"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

필터가 사용하는 NDIS 인터페이스의 부 버전을 나타낸다.

## 헷갈리는 점

구조체 Header의 Revision과는 별도 값이다.

## 확인 방법

[_NDIS_FILTER_DRIVER_CHARACTERISTICS (ndis.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_filter_driver_characteristics)에서 구성원 표의 `MinorNdisVersion` 표기를 확인한다.
