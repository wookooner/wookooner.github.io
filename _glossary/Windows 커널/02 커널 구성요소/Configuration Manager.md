---
title: "Configuration Manager"
ko: "구성 관리자 (레지스트리)"
kind: component
aliases: ["구성 관리자", "레지스트리 관리자"]
summary: "레지스트리를 구현하는 실행부 구성요소. 함수 접두사 Cm."
defined_in: "ntoskrnl.exe · Cm* 함수"
related: ["[[Registry hive]]", "[[Kernel callbacks]]", "[[Services key]]"]
status: draft
---

## 어떻게 쓰이나

- 레지스트리 파일(하이브)을 메모리에 올리고 키·값을 관리한다. → [[Registry hive]]
- 보안 제품은 `CmRegisterCallbackEx`로 레지스트리 작업을 감시한다. → [[Kernel callbacks]]
- 드라이버 설정·서비스 등록도 레지스트리에 있다. → [[Services key]]

## 헷갈리는 점

- 레지스트리 파서는 사용자 입력(하이브 파일)을 커널이 해석하는 복잡한 코드라 취약점이 꾸준히 나온다.
