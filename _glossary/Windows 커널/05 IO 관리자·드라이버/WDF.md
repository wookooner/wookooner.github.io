---
title: "WDF"
ko: "Windows 드라이버 프레임워크"
kind: "framework"
aliases: ["Windows Driver Frameworks"]
summary: "KMDF와 UMDF를 아우르는 드라이버 프레임워크 계열이다."
defined_in: "WDK"
related: ["[[KMDF]]", "[[UMDF]]"]
status: "draft"
---

## 어떻게 쓰이나

객체와 이벤트 콜백을 중심으로 드라이버를 구성한다. Echo는 커널 모드와 사용자 모드 변형을 비교할 수 있는 예다.

## 헷갈리는 점

WDF라는 이름만 보고 커널 모드에서 실행된다고 단정할 수 없다.

## 확인 방법

각 샘플 프로젝트의 대상 프레임워크와 산출물 종류를 대조한다. [원문 확인](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/components-of-a-simple-kmdf-driver)
