---
title: "MSR"
ko: "모델 특정 레지스터"
kind: variable
aliases: ["Model Specific Register", "LSTAR", "IA32_LSTAR", "rdmsr", "wrmsr"]
summary: "Model Specific Register. CPU 동작을 설정하는 특수 레지스터들. rdmsr/wrmsr 명령으로 커널 모드에서만 접근한다."
defined_in: "CPU 구조 (x86/x64)"
related: ["[[KiSystemCall64]]", "[[System call]]", "[[PatchGuard]]"]
status: draft
---

## 어떻게 쓰이나

- `IA32_LSTAR`(0xC0000082): `syscall` 진입 주소 → [[KiSystemCall64]].
- `IA32_EFER`, `IA32_GS_BASE`/`KERNEL_GS_BASE`(사용자↔커널 `gs` 전환에 쓰임) 등.

## 헷갈리는 점

- LSTAR 변조(시스템 콜 후킹)는 [[PatchGuard]] 감시 대상이고, [[VBS]] 환경에선 하이퍼바이저도 보호한다.

## 확인 방법

- WinDbg: `rdmsr c0000082`
