---
title: "VAD"
ko: "가상 주소 디스크립터"
kind: struct
aliases: ["_MMVAD", "MMVAD", "VadRoot", "Virtual Address Descriptor"]
summary: "Virtual Address Descriptor. 프로세스 사용자 주소 공간의 할당 영역(범위, 권한, 매핑된 파일)을 기록한 트리 노드."
defined_in: "ntoskrnl.exe · 비공개 구조체"
related: ["[[Virtual memory]]", "[[Memory Manager]]", "[[Section object]]"]
status: draft
---

## 어떻게 쓰이나

- `VirtualAlloc`, 파일 매핑, DLL 로드마다 VAD가 생긴다.
- [[EPROCESS|_EPROCESS]]의 `VadRoot`가 트리(AVL) 루트.
- [[Page fault]]가 나면 Memory Manager가 VAD를 보고 이 주소가 유효한 할당인지 판단한다.

## 헷갈리는 점

- VAD는 "예약·약속된 영역"의 기록이고, 실제 물리 페이지 연결은 [[PTE]]가 한다.

## 확인 방법

- `!vad`, `!vad <주소>`
