---
title: "_KPCR"
ko: "프로세서 제어 영역"
kind: struct
decl: ntddk
aliases: ["KPCR", "KPRCB", "_KPRCB", "Processor Control Region"]
summary: "Kernel Processor Control Region. CPU(코어)마다 하나씩 있는, 그 CPU의 상태를 담은 커널 구조체."
defined_in: "ntddk.h · 일부 필드만 선언된 공개 구조체 (전체 레이아웃은 공개 PDB의 _KPCR)"
related: ["[[KTHREAD]]", "[[TEB]]", "[[MSR]]"]
status: draft
---

## 어떻게 쓰이나

- x64 커널 모드에서는 `GS` 세그먼트가 현재 CPU의 KPCR을 가리킨다.
- 안에 `_KPRCB`(Processor Control Block, 필드명 `Prcb`)가 들어 있고, 여기에 `CurrentThread`(현재 [[KTHREAD]]) 등이 있다.
- 익스플로잇 셸코드에 자주 나오는 `mov rax, gs:[188h]`가 "현재 스레드"를 읽는 코드다. (오프셋은 버전별로 확인)

## 헷갈리는 점

- 사용자 모드의 `gs`는 [[TEB]]를 가리킨다. 같은 `gs`라도 모드에 따라 가리키는 대상이 다르다.

## 확인 방법

- WinDbg: `!pcr`, `!prcb`, `dt nt!_KPCR`
