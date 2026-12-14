---
title: "PsGetThreadExitStatus"
ko: "스레드 종료 상태 조회"
kind: function
summary: "이 루틴은 주어진 스레드의 종료 상태를 반환한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetthreadexitstatus"
---

## 공식 설명

> This routine returns the exit status for a given thread.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL |
| 최소 지원 | Windows 10, version 1703 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Thread` | in | A pointer to an executive thread object structure (ETHREAD). |  |

## 반환값

If the thread is being or has been deleted, this routine returns the exit status of the thread.

## 출처

- Microsoft Learn: [PsGetThreadExitStatus](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetthreadexitstatus)
