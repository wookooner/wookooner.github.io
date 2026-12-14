---
title: "PsGetProcessId"
ko: "프로세스 ID 조회"
kind: function
summary: "PsGetProcessId 루틴은 지정한 프로세스와 연결된 프로세스 식별자(프로세스 ID)를 반환한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Process Manager]]"
related: ["[[ObReferenceObjectByHandle]]", "[[IoGetCurrentProcess]]", "[[PsGetCurrentProcessId]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetprocessid"
---

## 공식 설명

> The PsGetProcessId routine returns the process identifier (process ID) that is associated with a specified process.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Process` | in | A pointer to a process object structure. |  |

## 반환값

PsGetProcessId returns the process ID of the process that the Process parameter specifies.

## 출처

- Microsoft Learn: [PsGetProcessId](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetprocessid)
