---
title: "KeUnstackDetachProcess"
ko: "프로세스 주소 공간에서 분리"
kind: function
summary: "현재 스레드를 프로세스 주소 공간에서 분리하고 이전 연결 상태를 복원한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-keunstackdetachprocess"
---

## 공식 설명

> The KeUnstackDetachProcess routine detaches the current thread from the address space of a process and restores the previous attach state.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ApcState` | in | Opaque pointer to a KAPC_STATE structure that was returned from a previous call to KeStackAttachProcess. |  |

## 출처

- Microsoft Learn: [KeUnstackDetachProcess](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-keunstackdetachprocess)
