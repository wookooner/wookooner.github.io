---
title: "Race condition"
ko: "경쟁 조건"
kind: bugclass
aliases: ["Race", "경쟁 조건", "Data race", "레이스 컨디션"]
summary: "여러 스레드가 같은 데이터를 적절한 잠금 없이 동시에 다뤄, 실행 순서에 따라 결과가 달라지는 버그."
related: ["[[Double fetch]]", "[[Use-after-free]]", "[[Reference count]]", "[[IRQL]]"]
status: draft
---

## 어떻게 쓰이나

- 커널 예: 한 스레드가 객체를 해제하는 동안 다른 스레드가 사용 → [[Use-after-free]]; 두 IOCTL이 동시에 같은 전역 버퍼를 수정.
- 막는 법: 스핀락(`KeAcquireSpinLock`), 뮤텍스·리소스(`ExAcquireResourceExclusiveLite`), 원자적 연산(`InterlockedIncrement`), 올바른 [[Reference count|참조 카운트]].
- 익스플로잇은 경쟁 구간(window)을 넓히거나 여러 번 시도해 원하는 순서를 만든다.

## 헷갈리는 점

- [[Double fetch]]는 사용자 메모리를 두고 벌어지는 경쟁의 특수한 경우다.
- 재현이 들쭉날쭉해서 "가끔 BSOD"로 보인다. 재현율과 조건을 함께 기록한다.
- 잠금을 쥔 채 높은 [[IRQL]]에서 할 수 없는 일을 하면 또 다른 버그가 된다.
