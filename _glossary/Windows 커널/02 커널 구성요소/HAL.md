---
title: "HAL"
ko: "하드웨어 추상화 계층"
kind: component
aliases: ["hal.dll", "Hardware Abstraction Layer", "하드웨어 추상화 계층"]
summary: "Hardware Abstraction Layer. 칩셋·인터럽트 컨트롤러·타이머 같은 하드웨어 차이를 감춰주는 계층."
defined_in: "C:\\Windows\\System32\\hal.dll"
related: ["[[ntoskrnl.exe]]", "[[Executive]]"]
status: draft
---

## 어떻게 쓰이나

- 파일은 `hal.dll`. 함수 이름이 `Hal`로 시작한다(`HalGetBusData` 등).
- 커널과 드라이버는 하드웨어를 직접 다루지 않고 HAL을 거친다.

## 헷갈리는 점

- 이름이 `.dll`이지만 커널 모드 모듈이다.

## 확인 방법

- WinDbg: `lm m hal`
