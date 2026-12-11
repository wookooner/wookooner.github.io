---
title: "NdisFRegisterFilterDriver"
ko: "NDIS 필터 드라이버 등록"
kind: "function"
aliases: []
summary: "NDIS에 필터 드라이버와 해당 드라이버가 제공하는 콜백 집합을 등록한다."
defined_in: "ndis.h"
related: ["[[DriverEntry]]", "[[NDIS_FILTER_DRIVER_CHARACTERISTICS]]"]
status: "draft"
---

## 어떻게 쓰이나

NDIS 경량 필터 샘플은 초기화 때 특성 구조체를 채우고 등록 결과를 확인한다.

## 헷갈리는 점

드라이버 등록과 특정 네트워크 어댑터에 필터 모듈을 붙이는 단계는 다르다.

## 확인 방법

filter.c에서 등록 전 AttachHandler·PauseHandler·RestartHandler에 넣은 함수를 찾는다. [원문 확인](https://github.com/microsoft/Windows-driver-samples/blob/bc620750290b6bd463a8168ade5e54255ab9cac7/network/ndis/filter/filter.c)
