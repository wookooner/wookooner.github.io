---
title: "Info leak"
ko: "정보 누출"
kind: concept
aliases: ["Information disclosure", "Information leak", "정보 누출", "Memory disclosure", "Kernel address leak"]
summary: "커널 주소나 메모리 내용이 권한 없는 쪽에 새어 나가는 것. 주로 KASLR을 우회하는 데 쓰인다."
related: ["[[KASLR]]", "[[Uninitialized memory]]", "[[SystemBuffer]]", "[[LPE]]"]
status: draft
---

## 어떻게 쓰이나

- 원인: [[Uninitialized memory]]를 사용자에게 복사, [[IO_STATUS_BLOCK|Information]] 길이를 크게 돌려줌, 커널 주소를 그대로 반환하는 API·드라이버 출력.
- 익스플로잇에서 다른 버그(쓰기 버그)와 묶어 쓴다. 커널 주소를 모르면 쓰기 버그만으로는 어디를 바꿀지 모른다. → [[KASLR]]

## 헷갈리는 점

- Windows는 Low IL·[[AppContainer]]에서의 커널 주소 조회를 막아 왔고, 최근 빌드는 일반 사용자에게도 제한을 넓히고 있다(버전별 확인).
- 누출된 값이 "커널 주소"인지 "그냥 쓰레기 값"인지 구분해서 기록한다. 영향 평가가 달라진다.
