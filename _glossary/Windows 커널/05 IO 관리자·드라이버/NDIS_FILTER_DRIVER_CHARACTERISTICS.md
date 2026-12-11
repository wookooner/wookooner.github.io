---
title: "NDIS_FILTER_DRIVER_CHARACTERISTICS"
ko: "NDIS 필터 드라이버 특성"
kind: "struct"
aliases: []
summary: "NDIS 필터의 버전·이름·이벤트 처리 함수 등 등록 정보를 담는 구조체다."
defined_in: "ndis.h"
related: ["[[NdisFRegisterFilterDriver]]"]
status: "draft"
---

## 어떻게 쓰이나

AttachHandler는 필터 모듈을 붙일 때, PauseHandler와 RestartHandler는 모듈 상태를 바꿀 때 호출할 구현을 지정한다.

## 헷갈리는 점

어댑터별 상태 저장소나 패킷 데이터 구조체가 아니다.

## 확인 방법

등록부에서 콜백 포인터를 따라가 각 함수가 받는 컨텍스트를 비교한다. [원문 확인](https://github.com/microsoft/Windows-driver-samples/blob/bc620750290b6bd463a8168ade5e54255ab9cac7/network/ndis/filter/filter.c)
