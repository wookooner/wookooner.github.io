---
title: "CR3"
ko: "페이지 테이블 기준 레지스터"
kind: variable
aliases: ["DirectoryTableBase", "DirBase"]
summary: "현재 주소 공간의 최상위 페이지 테이블(PML4) 물리 주소를 담는 CPU 레지스터."
defined_in: "CPU 구조 (x86/x64)"
related: ["[[Paging]]", "[[KPROCESS]]", "[[KVA Shadow]]"]
status: draft
---

## 어떻게 쓰이나

- 프로세스마다 값이 다르다. 문맥 전환 시 커널이 CR3를 바꿔 주소 공간을 교체한다.
- Windows에서는 [[KPROCESS|_KPROCESS]]의 `DirectoryTableBase`가 그 프로세스의 CR3 값.
- [[Paging]]의 출발점이다.

## 헷갈리는 점

- [[KVA Shadow]]가 켜지면 프로세스마다 커널용/사용자용 CR3 두 개를 쓴다.
- [[KeStackAttachProcess]]는 결국 CR3를 다른 프로세스 것으로 바꾸는 일이다.

## 확인 방법

- WinDbg: `r cr3`, `!process 0 0`의 `DirBase` 값
