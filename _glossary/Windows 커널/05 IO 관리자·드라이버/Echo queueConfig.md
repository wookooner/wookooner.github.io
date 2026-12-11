---
title: "Echo queueConfig"
ko: "Echo 큐 초기화의 지역 변수"
kind: "variable"
aliases: []
summary: "EchoQueueInitialize에서 큐를 생성하기 전에 설정을 모으는 WDF_IO_QUEUE_CONFIG 형식 지역 변수다."
defined_in: "Echo KMDF · AutoSync/queue.c"
related: ["[[WDF_IO_QUEUE_CONFIG]]", "[[WdfIoQueueCreate]]"]
status: "draft"
---

## 어떻게 쓰이나

변수의 주소로 초기화 도우미를 호출한 뒤 콜백 포인터를 채운다. 생성 호출의 출력 핸들과 구분해 읽는다.

## 헷갈리는 점

다른 함수의 동명 지역 변수는 같은 저장소가 아니다. 최적화된 빌드에 소스 이름이 그대로 남는다는 보장도 없다.

## 확인 방법

queue.c에서 선언 → 기본값 설정 → 콜백 지정 → 생성 호출 순서로 표시한다. [원문 확인](https://github.com/microsoft/Windows-driver-samples/blob/bc620750290b6bd463a8168ade5e54255ab9cac7/general/echo/kmdf/driver/AutoSync/queue.c)
