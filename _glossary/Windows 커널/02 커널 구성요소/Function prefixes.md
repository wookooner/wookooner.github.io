---
title: "Function prefixes"
ko: "커널 함수 접두사 규칙"
kind: concept
aliases: ["함수 접두사", "커널 함수 접두사"]
summary: "커널 함수 이름 앞 2~3글자는 그 함수가 속한 구성요소를 뜻한다. 이름만 보고 어디 소속인지 알 수 있다."
related: ["[[Executive]]", "[[Nt vs Zw]]", "[[ntoskrnl.exe]]"]
status: draft
---

## 접두사 표

| 접두사 | 구성요소 | 예 |
|---|---|---|
| `Ke` / `Ki` | 커널 계층 (스케줄링, 동기화, 인터럽트) | `KeStackAttachProcess`, `KiSystemCall64` |
| `Ex` | 실행부 지원 (풀, 락, 작업 큐) | `ExAllocatePool2` |
| `Ob` | [[Object Manager]] | `ObReferenceObjectByHandle` |
| `Io` | [[IO Manager]] | `IoCreateDevice`, `IoCompleteRequest` |
| `Mm` / `Mi` | [[Memory Manager]] | `MmGetSystemRoutineAddress` |
| `Ps` / `Psp` | [[Process Manager]] | `PsLookupProcessByProcessId` |
| `Se` | [[Security Reference Monitor]] | `SeAccessCheck` |
| `Cm` | [[Configuration Manager]] (레지스트리) | `CmRegisterCallbackEx` |
| `Rtl` | 런타임 라이브러리 (문자열, 리스트 등) | `RtlInitUnicodeString` |
| `Fsrtl` / `Flt` | 파일 시스템 런타임 / [[Minifilter]] | `FltRegisterFilter` |
| `Po` / `Pnp` | 전원 / PnP | `PoCallDriver` |
| `Hal` | [[HAL]] | `HalGetBusData` |
| `Nt` / `Zw` | 시스템 서비스 | `NtCreateFile`, `ZwClose` → [[Nt vs Zw]] |
| `Kd` / `Dbg` | 커널 디버거 | `DbgPrint` |

## 헷갈리는 점

- 접두사 뒤에 **i** 또는 **p**가 붙으면 내부(private) 함수다: `Ki`, `Mi`, `Iop`, `Psp`, `Obp`. 문서화·익스포트되지 않는 경우가 많다.
- 구조체 이름의 `E`/`K`(`_EPROCESS`/`_KPROCESS`)도 같은 계층 구분이다. → [[Executive]]
