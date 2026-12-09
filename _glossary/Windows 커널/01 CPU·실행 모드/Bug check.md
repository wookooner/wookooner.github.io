---
title: "Bug check"
ko: "버그체크 (BSOD)"
kind: concept
aliases: ["버그체크", "BSOD", "KeBugCheckEx", "블루스크린"]
summary: "커널이 더 진행하면 위험하다고 판단해 시스템을 의도적으로 멈추는 것. 흔히 말하는 블루스크린(BSOD)."
related: ["[[Bug check codes]]", "[[CrashControl]]", "[[WinDbg commands]]"]
status: draft
---

## 어떻게 쓰이나

- `KeBugCheckEx(코드, 인자1, 인자2, 인자3, 인자4)`가 호출되면 화면이 멈추고 덤프가 저장된다.
- 코드 하나와 인자 4개가 원인 분석의 시작점이다. → [[Bug check codes]]
- 덤프 저장 방식은 [[CrashControl]] 설정을 따른다.

## 헷갈리는 점

- 커널 퍼징·익스플로잇 연구에서는 BSOD가 곧 "버그 발견" 신호다. 덤프를 `!analyze -v`로 본다.
- 디버거가 붙어 있으면 BSOD 대신 디버거에서 멈춘다.

## 확인 방법

- WinDbg: `!analyze -v`, `.bugcheck`
