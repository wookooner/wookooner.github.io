---
title: "PTE"
ko: "페이지 테이블 항목"
kind: struct
aliases: ["Page Table Entry", "_MMPTE", "MMPTE", "U/S bit"]
summary: "Page Table Entry. 가상 페이지 하나가 어느 물리 페이지에 연결되는지와 권한(쓰기, 사용자 접근, 실행 금지)을 담은 8바이트 항목."
defined_in: "CPU 구조 (x64) · Windows 구조체 _MMPTE"
related: ["[[Paging]]", "[[NX]]", "[[SMEP]]", "[[HVCI]]", "[[Page fault]]"]
status: draft
---

## 어떻게 쓰이나

- 주요 비트: Valid(P, 존재), Write(R/W), Owner(U/S, 사용자 접근 허용), Accessed, Dirty, NX(63번, 실행 금지).
- Windows는 페이지 테이블을 가상 주소 공간에 스스로 매핑해 둔다(self-map). 그래서 가상 주소로 PTE 위치를 계산할 수 있다.
- Windows 구조체 이름은 `_MMPTE`(하드웨어 형식 `_MMPTE_HARDWARE`).

## 헷갈리는 점

- self-map 기준 주소는 옛날엔 고정이었지만 지금은 부팅마다 랜덤이다. → [[KASLR]]
- PTE의 U/S·NX 비트를 바꾸면 [[SMEP]]·[[NX]]를 우회할 수 있다는 기법이 알려져 있다. [[HVCI]] 환경에서는 하이퍼바이저가 커널 페이지 권한을 강제한다(SLAT).
- Valid가 0인 PTE는 "페이지 파일에 있음", "아직 안 만듦" 등 소프트웨어 상태를 담는다.

## 확인 방법

- `!pte <가상주소>`, `dt nt!_MMPTE_HARDWARE`
