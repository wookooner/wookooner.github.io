---
title: "ksthunk.sys"
ko: "커널 스트리밍 호환 지원 모듈"
kind: "file"
aliases: []
summary: "커널 스트리밍에서 호출 환경 간 형식 차이를 중개하는 Windows 지원 드라이버다."
defined_in: "Windows 그래픽·오디오 스택"
related: ["[[Device stack]]"]
status: "draft"
---

## 어떻게 쓰이나

커널 스트리밍에서 호출 환경 간 형식 차이를 중개하는 Windows 지원 드라이버다.

## 헷갈리는 점

형식 변환 계층과 실제 미디어 데이터 처리를 구분한다.

## 확인 방법

수집한 「Windows 구성 요소별 파일 색인」의 `ksthunk.sys` 표기와 대조한다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/display/windows-vista-display-driver-model-design-guide).
