---
title: "IDT"
ko: "인터럽트 디스크립터 테이블"
kind: struct
aliases: ["Interrupt Descriptor Table", "인터럽트 디스크립터 테이블", "KiPageFault"]
summary: "Interrupt Descriptor Table. 인터럽트·예외 번호별로 어떤 커널 핸들러를 부를지 적힌 CPU 표."
defined_in: "CPU 구조 (x86/x64) · Windows가 부팅 시 채움"
related: ["[[Page fault]]", "[[MSR]]", "[[PatchGuard]]"]
status: draft
---

## 어떻게 쓰이나

- CPU마다 하나씩 있고, `IDTR` 레지스터가 주소를 가리킨다.
- 예: 벡터 0x0E(페이지 폴트) → `KiPageFault` → [[Page fault]] 처리, 0x03(브레이크포인트) → `KiBreakpointTrap`.
- 시스템 콜은 x64에서 IDT가 아니라 `syscall` 명령과 [[MSR]]을 쓴다. (옛 x86은 `int 2Eh`로 IDT 사용)

## 헷갈리는 점

- IDT 변조는 [[PatchGuard]] 감시 대상이다.

## 확인 방법

- WinDbg: `!idt`
