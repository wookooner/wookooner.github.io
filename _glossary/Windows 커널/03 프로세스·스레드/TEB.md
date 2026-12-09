---
title: "TEB"
ko: "스레드 환경 블록"
kind: struct
aliases: ["_TEB", "Thread Environment Block"]
summary: "Thread Environment Block. 스레드마다 사용자 모드 메모리에 있는 정보 블록(스택 범위, TLS, 마지막 오류 등)."
defined_in: "ntdll.dll이 사용 · 사용자 모드 메모리"
related: ["[[PEB]]", "[[KTHREAD]]", "[[KPCR]]"]
status: draft
---

## 어떻게 쓰이나

- x64 사용자 모드에서 `gs` 세그먼트가 현재 스레드의 TEB를 가리킨다. `gs:[30h]` = TEB 자신, `gs:[60h]` = [[PEB]].
- `GetLastError()` 값, TLS 슬롯, 스택 범위 등이 여기 있다.
- 커널의 [[KTHREAD|_KTHREAD]]의 `Teb` 필드가 이 주소를 가진다.

## 헷갈리는 점

- 커널 모드에서는 `gs`가 [[KPCR|_KPCR]]을 가리킨다. 같은 레지스터, 모드별로 다른 대상.
- 사용자가 바꿀 수 있는 메모리라 커널이 믿으면 안 된다.

## 확인 방법

- `!teb`, `dt nt!_TEB`
