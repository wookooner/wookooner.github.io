---
title: "가상 메모리"
ko: "Virtual memory"
kind: concept
aliases: ["Virtual memory"]
summary: "프로그램이 보는 주소(가상 주소)를 실제 물리 메모리 주소와 분리하는 방식. 프로세스마다 따로 주소 공간을 가진다."
related: ["[[Paging]]", "[[PTE]]", "[[CR3]]", "[[VAD]]", "[[KASLR]]", "[[Address space]]", "[[Virtual address]]"]
status: draft
---

## 어떻게 쓰이나

- x64 Windows: 아래 절반(`0x00000000'00000000` ~ `0x00007FFF'FFFFFFFF`, 128TB)은 사용자 영역, 위 절반(`0xFFFF8000'00000000`~)은 커널 영역.
- 사용자 영역은 프로세스마다 다르고, 커널 영역은 모든 프로세스가 공유한다(세션 영역 등 예외).
- 가상 → 물리 변환은 [[Paging|페이지 테이블]]로 하고, 시작점은 [[CR3]].
- 프로세스의 사용자 영역 할당 기록은 [[VAD]] 트리에 있다.

## 헷갈리는 점

- 커널 주소가 모든 프로세스에 보인다고 사용자 모드가 읽을 수 있는 건 아니다. 페이지 권한(U/S 비트)이 막는다. → [[PTE]]
- 커널 주소 배치는 부팅마다 랜덤이다. → [[KASLR]]

## 확인 방법

- `!address`, `!vprot <주소>`, `!pte <주소>`
