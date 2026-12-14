---
title: "PsGetCurrentThreadTeb"
ko: "현재 스레드 TEB 조회"
kind: function
summary: "PsGetCurrentThreadTeb 루틴은 현재 스레드의 스레드 환경 블록(TEB)을 반환하며, 호출은 커널 모드에서 이루어져야 한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetcurrentthreadteb"
---

## 공식 설명

> The PsGetCurrentThreadTeb routine returns the Thread Environment Block (TEB) of the current thread. The call must be made in kernel-mode.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Any level (see Remarks) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 7 and later versions of Windows. |

## 반환값

A pointer to the thread environment block of the current thread.

## 출처

- Microsoft Learn: [PsGetCurrentThreadTeb](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetcurrentthreadteb)
