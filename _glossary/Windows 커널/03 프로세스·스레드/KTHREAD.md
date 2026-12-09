---
title: "_KTHREAD"
ko: "커널 스레드 블록"
kind: struct
aliases: ["KTHREAD", "Tcb", "KeGetCurrentThread"]
summary: "스레드 객체의 커널 계층 부분. 스케줄링 상태, 커널 스택, PreviousMode 등을 담는다."
defined_in: "ntoskrnl.exe · 비공개 구조체"
related: ["[[ETHREAD]]", "[[PreviousMode]]", "[[KPCR]]", "[[APC]]"]
status: draft
---

## 어떻게 쓰이나

- `_ETHREAD`의 첫 필드 `Tcb`.
- 자주 나오는 필드: `PreviousMode`([[PreviousMode]]), `ApcState`(소속 프로세스·[[APC]] 큐), `Teb`([[TEB]] 주소), `KernelStack`, `State`, `Priority`.
- 현재 CPU에서 도는 스레드는 [[KPCR|_KPRCB]]의 `CurrentThread`가 가리킨다. `KeGetCurrentThread()`.

## 헷갈리는 점

- `ApcState.Process`가 "지금 주소 공간이 붙어 있는 프로세스"다. [[KeStackAttachProcess|attach]] 중이면 원래 소속 프로세스와 다를 수 있다.
- 익스플로잇 글에서 `PreviousMode`를 KernelMode(0)로 바꾸는 기법이 언급된다. 최근 빌드에는 완화가 들어가 있다(버전별 확인).

## 확인 방법

- `dt nt!_KTHREAD`, `!thread`
