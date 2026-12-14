---
title: "ZwTerminateProcess"
ko: "프로세스 종료"
kind: function
summary: "ZwTerminateProcess 루틴은 프로세스와 그 모든 스레드를 종료한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Process Manager]]"
related: ["[[NtOpenProcess]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwterminateprocess"
---

## 공식 설명

> The ZwTerminateProcess routine terminates a process and all of its threads.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ProcessHandle` | in, optional | A handle to the process object that represents the process to be terminated. |  |
| `ExitStatus` | in | An NTSTATUS value that the operating system uses as the final status for the process and each of its threads. |  |

## 반환값

ZwTerminateProcess returns STATUS_SUCCESS if the operation succeeds.

## 출처

- Microsoft Learn: [ZwTerminateProcess](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwterminateprocess)
