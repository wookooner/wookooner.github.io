---
title: "AppContainer"
ko: "앱 컨테이너 샌드박스"
kind: mitigation
aliases: ["Low box token", "LowBox", "Capability SID"]
summary: "앱을 강하게 격리하는 샌드박스 토큰. 명시된 기능(capability)만 쓸 수 있다. UWP 앱과 브라우저 렌더러가 쓴다."
related: ["[[Integrity level]]", "[[TOKEN]]", "[[SID]]"]
status: draft
---

## 어떻게 쓰이나

- 토큰에 패키지 SID(`S-1-15-2-…`)와 기능 SID(`S-1-15-3-…`)가 들어가고, 무결성은 Low.
- 파일·레지스트리·네트워크 접근이 기본 거부. 객체가 그 패키지/기능 SID에 명시적으로 허용해야 한다.
- "Low box token"이라고도 부른다.

## 헷갈리는 점

- 샌드박스 탈출 체인에서 커널 버그가 쓰이는 이유: AppContainer에서도 시스템 콜·일부 드라이버 장치는 접근 가능하기 때문.
- Low IL만 쓰는 옛 샌드박스보다 훨씬 제한이 강하다. → [[Integrity level]]
