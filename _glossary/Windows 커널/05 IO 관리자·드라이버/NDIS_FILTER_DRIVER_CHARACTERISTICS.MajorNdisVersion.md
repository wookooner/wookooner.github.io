---
title: "NDIS_FILTER_DRIVER_CHARACTERISTICS.MajorNdisVersion"
ko: "대상 NDIS 주 버전"
kind: "field"
aliases: []
summary: "필터 드라이버가 사용하는 NDIS 인터페이스의 주 버전을 표시한다."
defined_in: "NDIS_FILTER_DRIVER_CHARACTERISTICS 구조체의 멤버"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

필터 드라이버가 사용하는 NDIS 인터페이스의 주 버전을 표시한다.

## 헷갈리는 점

필터 자체의 주 버전은 MajorDriverVersion에 기록한다.

## 확인 방법

[_NDIS_FILTER_DRIVER_CHARACTERISTICS (ndis.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_filter_driver_characteristics)에서 구성원 표의 `MajorNdisVersion` 표기를 확인한다.
