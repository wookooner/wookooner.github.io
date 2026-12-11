---
title: "WdfFdoInitSetFilter"
ko: "WDF 필터 장치 초기화 지정"
kind: "function"
aliases: []
summary: "생성할 프레임워크 장치가 필터 드라이버의 장치임을 초기화 단계에서 표시한다."
defined_in: "wdffdo.h"
related: ["[[Device stack]]", "[[KMDF]]"]
status: "draft"
---

## 어떻게 쓰이나

Moufiltr에서는 장치 초기화 정보를 받은 뒤 이 함수를 호출하고 장치와 큐를 구성한다.

## 헷갈리는 점

입력 패킷 자체를 변경하거나 장치 스택에 필터를 설치하는 호출은 아니다.

## 확인 방법

moufiltr.c에서 이 호출과 장치 생성의 순서를 확인한다. [원문 확인](https://github.com/microsoft/Windows-driver-samples/blob/bc620750290b6bd463a8168ade5e54255ab9cac7/input/moufiltr/moufiltr.c)
