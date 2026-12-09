---
title: "_KPROCESS"
ko: "커널 프로세스 블록"
kind: struct
aliases: ["KPROCESS", "Pcb"]
summary: "프로세스 객체의 커널 계층 부분. _EPROCESS 맨 앞 필드 Pcb로 들어 있다."
defined_in: "ntoskrnl.exe · 비공개 구조체"
related: ["[[EPROCESS]]", "[[CR3]]", "[[KTHREAD]]", "[[Executive]]"]
status: draft
---

## 어떻게 쓰이나

- 스케줄링·주소 공간처럼 커널 계층(Ke)이 쓰는 정보를 담는다.
- `DirectoryTableBase` = 그 프로세스의 [[CR3]] 값(페이지 테이블 루트).
- 그 프로세스의 스레드 목록, 기본 우선순위, 실행 가능 CPU 마스크 등도 여기 있다.

## 헷갈리는 점

- `_EPROCESS`의 첫 필드라서 `_EPROCESS` 주소 = `_KPROCESS` 주소다. 분석글에서 둘을 섞어 부르는 이유.
- E/K 계층 구분 → [[Executive]]

## 확인 방법

- `dt nt!_KPROCESS`, `dt nt!_EPROCESS Pcb.`
