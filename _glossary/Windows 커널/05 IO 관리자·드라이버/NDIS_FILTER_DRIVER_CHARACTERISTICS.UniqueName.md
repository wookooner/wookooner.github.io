---
title: "NDIS_FILTER_DRIVER_CHARACTERISTICS.UniqueName"
ko: "필터의 고유 이름"
kind: "field"
aliases: []
summary: "NDIS 필터 드라이버를 구별하기 위해 등록하는 고유 이름이다."
defined_in: "NDIS_FILTER_DRIVER_CHARACTERISTICS 구조체의 멤버"
related: ["[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

NDIS 필터 드라이버를 구별하기 위해 등록하는 고유 이름이다.

## 헷갈리는 점

사용자에게 보여 줄 이름은 FriendlyName에 따로 기록한다.

## 확인 방법

[_NDIS_FILTER_DRIVER_CHARACTERISTICS (ndis.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_filter_driver_characteristics)에서 구성원 표의 `UniqueName` 표기를 확인한다.
