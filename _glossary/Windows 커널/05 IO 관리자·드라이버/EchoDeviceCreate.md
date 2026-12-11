---
title: "EchoDeviceCreate"
ko: "Echo 장치 생성 도우미"
kind: "function"
aliases: []
summary: "Echo의 장치 추가 경로에서 장치 객체를 만들고 인터페이스와 큐 설정을 이어가는 함수다."
defined_in: "Echo KMDF AutoSync 샘플"
related: ["[[Echo QUEUE_CONTEXT]]"]
status: "draft"
---

## 어떻게 쓰이나

Echo의 장치 추가 경로에서 장치 객체를 만들고 인터페이스와 큐 설정을 이어가는 함수다.

## 헷갈리는 점

운영체제가 모든 드라이버에 요구하는 이름은 아니다.

## 확인 방법

수집한 「Echo AutoSync: 한국어 코드 읽기」의 `EchoDeviceCreate` 표기와 대조한다. [Microsoft Echo AutoSync 원본](https://github.com/microsoft/Windows-driver-samples/tree/bc620750290b6bd463a8168ade5e54255ab9cac7/general/echo/kmdf/driver/AutoSync). 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/creating-i-o-queues).
