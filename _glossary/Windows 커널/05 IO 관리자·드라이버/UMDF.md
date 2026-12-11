---
title: "UMDF"
ko: "사용자 모드 드라이버 프레임워크"
kind: "framework"
aliases: ["User-Mode Driver Framework"]
summary: "Windows 드라이버를 사용자 모드 호스트 프로세스에서 실행하도록 지원하는 프레임워크다."
defined_in: "WDK"
related: ["[[WDF]]", "[[KMDF]]"]
status: "draft"
---

## 어떻게 쓰이나

UMDF 2는 KMDF와 여러 객체·콜백 이름을 공유한다. 같은 이름이 어느 환경에서 실행되는지는 해당 프로젝트가 결정한다.

## 헷갈리는 점

일반 사용자 앱과 같다는 뜻이 아니다. UMDF 드라이버는 프레임워크가 수명과 콜백을 관리한다.

## 확인 방법

Echo의 UMDF 빌드 산출물과 KMDF 빌드 산출물을 비교한다. [원문 확인](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/components-of-a-simple-kmdf-driver)
