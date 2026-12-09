---
title: "Token stealing"
ko: "토큰 탈취"
kind: concept
aliases: ["토큰 탈취", "Token swap", "Token stealing shellcode", "EX_FAST_REF"]
summary: "커널 쓰기 능력으로 현재 프로세스의 토큰 포인터를 SYSTEM 프로세스의 토큰으로 바꿔 SYSTEM 권한을 얻는 data-only 기법."
related: ["[[TOKEN]]", "[[EPROCESS]]", "[[PsInitialSystemProcess]]", "[[Arbitrary read-write]]", "[[LPE]]"]
status: draft
---

## 어떻게 쓰이나

- 개념: [[PsInitialSystemProcess]] → [[System process|System 프로세스]]의 [[EPROCESS|_EPROCESS]] → `Token` 값을 읽어, 자기 프로세스 `_EPROCESS.Token`에 넣는다.
- `Token` 필드는 `EX_FAST_REF`라 하위 비트가 참조 카운트용이다. 이 점이 분석글에 자주 언급된다.
- 같은 계열: 토큰의 [[Privilege|특권]] 비트를 모두 켜기, [[PreviousMode]] 바꾸기.

## 헷갈리는 점

- 코드를 실행하지 않고 데이터만 바꾸므로 [[HVCI]]·[[SMEP]]로는 막히지 않는다. 그래서 HVCI 환경 익스플로잇의 표준 마무리로 쓰인다.
- [[PatchGuard]] 감시 대상이 아니다. 대신 EDR이 토큰 불일치를 탐지하기도 한다.
- 이 노트는 개념 설명만 담는다.
