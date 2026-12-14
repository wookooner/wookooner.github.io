---
title: "SeSinglePrivilegeCheck"
ko: "단일 특권 보유 검사"
kind: "function"
aliases: []
summary: "주어진 특권과 접근 모드를 바탕으로 단일 특권 검사를 수행하는 커널 지원 루틴이다."
defined_in: "Windows 권한 검사"
related: ["[[SePrivilegeCheck]]"]
status: "draft"
decl: ntddk
---

## 어떻게 쓰이나

주어진 특권과 접근 모드를 바탕으로 단일 특권 검사를 수행하는 커널 지원 루틴이다.

## 헷갈리는 점

특권 집합을 인수로 받는 SePrivilegeCheck와 구별한다.

## 확인 방법

[Windows Kernel-Mode Security Reference Monitor - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-security-reference-monitor)에서 `SeSinglePrivilegeCheck` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-sesingleprivilegecheck).

## 공식 레퍼런스 (Microsoft Learn)

> The SeSinglePrivilegeCheck routine checks for the passed privilege value in the context of the current thread.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 2000 and later versions of Windows. |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PrivilegeValue` | in | Specifies the LUID value of the privilege being checked. |  |
| `PreviousMode` | in | Specifies the previous execution mode, one of UserMode or KernelMode. |  |

### 반환값

SeSinglePrivilegeCheck returns TRUE if the current subject has the required privilege.

### 출처

- Microsoft Learn: [SeSinglePrivilegeCheck](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-sesingleprivilegecheck)
