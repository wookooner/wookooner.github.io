---
title: "Memory Manager"
ko: "메모리 관리자"
kind: component
aliases: ["메모리 관리자"]
summary: "가상 메모리, 페이징, 물리 메모리, 섹션(공유 메모리)을 관리하는 실행부 구성요소. 함수 접두사 Mm / Mi."
defined_in: "ntoskrnl.exe · Mm*/Mi* 함수"
related: ["[[Virtual memory]]", "[[Paging]]", "[[Kernel pool]]", "[[VAD]]", "[[PFN database]]", "[[Section object]]"]
status: draft
---

## 어떻게 쓰이나

- 프로세스마다 가상 주소 공간을 만들고([[VAD]]로 기록), [[Paging|페이지 테이블]]과 [[PFN database|물리 페이지 목록]]을 관리한다.
- [[Page fault]]를 처리한다(`MmAccessFault`).
- [[Section object|섹션 객체]](파일 매핑·공유 메모리)를 제공한다.
- 커널 힙인 [[Kernel pool|풀]]의 바탕 메모리도 여기서 나온다(할당 함수는 `Ex` 접두사).

## 헷갈리는 점

- 풀 할당 함수가 `Mm`이 아니라 `Ex`(`ExAllocatePool2`)인 이유: 풀은 실행부 지원 루틴으로 분류된다.
