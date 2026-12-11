---
title: "NDIS_FILTER_DRIVER_CHARACTERISTICS.MinorDriverVersion"
ko: "필터 드라이버 부 버전"
kind: "field"
aliases: []
summary: "필터 제작자가 부여한 드라이버의 부 버전이다."
defined_in: "NDIS_FILTER_DRIVER_CHARACTERISTICS 구조체의 멤버"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

필터 제작자가 부여한 드라이버의 부 버전이다.

## 헷갈리는 점

MinorNdisVersion과 작성 주체 및 의미가 다르다.

## 확인 방법

[_NDIS_FILTER_DRIVER_CHARACTERISTICS (ndis.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_filter_driver_characteristics)에서 구성원 표의 `MinorDriverVersion` 표기를 확인한다.
