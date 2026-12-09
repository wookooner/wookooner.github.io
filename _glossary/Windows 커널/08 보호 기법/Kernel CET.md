---
title: "Kernel CET"
ko: "커널 모드 하드웨어 강제 스택 보호"
kind: mitigation
aliases: ["Kernel-mode Hardware-enforced Stack Protection", "Shadow stack"]
summary: "커널 모드 하드웨어 강제 스택 보호. CPU의 shadow stack으로 함수 리턴 주소가 바뀌었는지 검사해 ROP를 막는다."
related: ["[[kCFG]]", "[[HVCI]]", "[[VBS]]"]
status: draft
---

## 어떻게 쓰이나

- Intel CET / AMD shadow stack 지원 CPU 필요. 함수 호출 때 리턴 주소를 별도의 보호된 스택에도 기록하고, 리턴 때 비교한다.
- Windows 11 22H2 무렵부터 선택 기능으로 제공되며 [[HVCI]]가 필요하다(버전별 확인).
- 드라이버가 호환되어야 한다(`/CETCOMPAT`).

## 헷갈리는 점

- 사용자 모드 CET(Hardware-enforced Stack Protection)와 별개 설정이다.
- [[kCFG]]는 간접 호출(앞으로 가는 흐름), CET는 리턴(뒤로 가는 흐름)을 보호한다.

## 확인 방법

- Windows 보안 → 장치 보안 → 코어 격리 → "커널 모드 하드웨어 강제 스택 보호"
