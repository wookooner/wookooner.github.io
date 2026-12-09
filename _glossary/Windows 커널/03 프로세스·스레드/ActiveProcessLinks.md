---
title: "ActiveProcessLinks"
ko: "활성 프로세스 연결 리스트"
kind: field
summary: "_EPROCESS 안의 LIST_ENTRY 필드. 살아 있는 모든 프로세스를 이중 연결 리스트로 잇는다."
defined_in: "_EPROCESS의 필드 (LIST_ENTRY)"
related: ["[[EPROCESS]]", "[[LIST_ENTRY]]", "[[PsActiveProcessHead]]"]
status: draft
---

## 어떻게 쓰이나

- 리스트 머리는 [[PsActiveProcessHead]]. 각 `_EPROCESS`의 `ActiveProcessLinks`가 앞뒤 프로세스의 같은 필드를 가리킨다.
- 프로세스 목록을 도는 코드: `Flink`를 따라가며 [[LIST_ENTRY|CONTAINING_RECORD]]로 `_EPROCESS` 시작 주소를 계산.
- WinDbg `!process 0 0`이 이 리스트를 쓴다.

## 헷갈리는 점

- 링크는 다음 `_EPROCESS` 시작이 아니라 다음 `_EPROCESS`의 **`ActiveProcessLinks` 필드**를 가리킨다. 필드 오프셋을 빼야 구조체 시작.
- 옛 루트킷의 프로세스 숨기기(DKOM)는 이 리스트에서 자기를 빼는 기법이었다. [[PatchGuard]]가 일부를 감시한다.

## 확인 방법

- `dt nt!_EPROCESS ActiveProcessLinks`, `dl nt!PsActiveProcessHead`
