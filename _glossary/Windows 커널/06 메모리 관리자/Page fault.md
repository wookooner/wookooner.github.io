---
title: "페이지 폴트"
ko: "Page fault"
kind: concept
aliases: ["Page fault", "#PF", "MmAccessFault", "CR2"]
summary: "CPU가 가상 주소를 변환하지 못하거나 권한이 맞지 않을 때 일으키는 예외(#PF, 벡터 0x0E)."
related: ["[[Paging]]", "[[IRQL]]", "[[Bug check codes]]", "[[IDT]]"]
status: draft
---

## 어떻게 쓰이나

- [[IDT]]의 0x0E → `KiPageFault` → `MmAccessFault`가 처리한다.
- 정상인 경우: 페이지가 페이지 파일에 있음 → 읽어 옴, 처음 접근 → 0으로 채운 페이지 할당, 쓰기 시 복사(copy-on-write).
- 잘못된 경우: 사용자 모드면 예외(`STATUS_ACCESS_VIOLATION`), 커널 모드면 [[SEH]]로 처리되거나 [[Bug check]].

## 헷갈리는 점

- 높은 [[IRQL]](`DISPATCH_LEVEL` 이상)에서는 페이지 폴트를 처리할 수 없다 → `IRQL_NOT_LESS_OR_EQUAL`.
- 커널이 없는 주소를 건드리면 `PAGE_FAULT_IN_NONPAGED_AREA`(0x50). → [[Bug check codes]]
- CR2 레지스터에 폴트 난 주소가 들어 있다.

## 확인 방법

- 덤프에서 `!analyze -v`, `r cr2`
