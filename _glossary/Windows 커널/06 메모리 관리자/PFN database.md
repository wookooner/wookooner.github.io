---
title: "PFN 데이터베이스"
ko: "PFN database"
kind: struct
aliases: ["PFN database", "PFN", "MmPfnDatabase", "_MMPFN", "Page Frame Number"]
summary: "물리 메모리 페이지마다 상태(사용 중, 비어 있음, 수정됨 등)를 기록한 커널 배열."
defined_in: "ntoskrnl.exe · 내부 데이터"
related: ["[[PTE]]", "[[Paging]]", "[[Memory Manager]]"]
status: draft
---

## 어떻게 쓰이나

- PFN = Page Frame Number = 물리 주소 / 4096.
- 배열 시작은 `nt!MmPfnDatabase`, 항목 구조체는 `_MMPFN`.
- 물리 페이지가 어느 PTE에 매핑되어 있는지, 참조 수 등을 담는다.

## 헷갈리는 점

- 가상 주소용 [[PTE]]와 짝을 이룬다: PTE는 가상 → 물리, PFN 항목은 물리 페이지의 상태.

## 확인 방법

- `!pfn <PFN>`, `!memusage`
