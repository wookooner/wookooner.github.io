---
title: "KiSystemCall64"
ko: "x64 시스템 콜 진입점"
kind: function
aliases: ["KiSystemCall64Shadow"]
summary: "x64에서 syscall 명령이 점프하는 커널 진입 함수. 사용자 모드 → 커널 모드 전환의 시작점."
defined_in: "ntoskrnl.exe · 내부 함수 (익스포트 안 됨)"
related: ["[[System call]]", "[[MSR]]", "[[SSDT]]", "[[KVA Shadow]]"]
status: draft
---

## 어떻게 쓰이나

- 주소는 [[MSR]] `IA32_LSTAR`(0xC0000082)에 들어 있고, `syscall` 실행 시 CPU가 그 주소로 점프한다.
- 커널 스택으로 전환하고 레지스터를 저장한 뒤, 시스템 콜 번호로 [[SSDT]]를 찾아 해당 `Nt*` 함수를 호출한다.
- [[KVA Shadow]]가 켜진 CPU에서는 `KiSystemCall64Shadow`가 먼저 실행된다.

## 헷갈리는 점

- `Ki` 접두사 = 커널 내부 함수(익스포트 안 됨). → [[Function prefixes]]
- 드라이버가 직접 부르는 함수가 아니다. 진입 경로를 이해하는 용도.

## 확인 방법

- `rdmsr c0000082` 결과를 `ln <주소>`로 확인
