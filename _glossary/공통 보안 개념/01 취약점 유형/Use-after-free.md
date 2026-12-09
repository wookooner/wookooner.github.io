---
title: "Use-after-free"
ko: "해제 후 사용"
kind: bugclass
aliases: ["UAF", "use after free", "해제 후 사용", "Double free", "이중 해제"]
summary: "해제된 메모리를 가리키는 포인터를 계속 쓰는 버그. 그 자리에 다른 데이터가 들어오면 엉뚱한 객체를 조작하게 된다."
related: ["[[Reference count]]", "[[ObDereferenceObject]]", "[[Race condition]]", "[[Pool spray]]", "[[Driver Verifier]]"]
status: draft
---

## 어떻게 쓰이나

- 커널에서 흔한 원인: [[Reference count|참조 카운트]] 짝 실수([[ObDereferenceObject]]를 한 번 더 부름), 완료한 [[IRP]]를 다시 만짐, [[DriverUnload]]에서 콜백을 해제하지 않음, 경쟁 상황에서 한 스레드가 해제하는 동안 다른 스레드가 사용([[Race condition]]).
- 해제된 자리에 공격자가 같은 크기의 데이터를 다시 할당하면([[Pool spray]]) 가짜 객체를 쓰게 만들 수 있다. 그래서 UAF는 [[LPE]]로 이어지기 쉽다.
- [[win32k.sys]] 객체 수명 관리 버그가 역사적으로 많았다.

## 헷갈리는 점

- 크래시 위치는 "해제"가 아니라 나중의 "사용" 지점이다. 덤프만 보면 원인을 놓치기 쉽다.
- [[Driver Verifier]]의 Special Pool, 풀 추적을 켜면 해제된 메모리 접근을 더 빨리 잡는다.
- 이중 해제(double free)는 같은 계열의 버그다.

## 확인 방법

- 덤프: `!analyze -v`, `!pool <주소>`(Free 상태 확인)
