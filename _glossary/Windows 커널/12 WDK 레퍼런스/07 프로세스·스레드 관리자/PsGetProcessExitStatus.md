---
title: "PsGetProcessExitStatus"
ko: "프로세스 종료 상태 조회"
kind: function
summary: "이 루틴은 프로세스의 종료 상태를 가져온다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
related: ["[[IoGetCurrentProcess]]", "[[ObReferenceObjectByHandle]]", "[[PsGetCurrentProcess]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetprocessexitstatus"
---

## 공식 설명

> This routine retrieves the exit status of a process.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL |
| 최소 지원 | Windows 10, version 1703 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Process` | in | A pointer to the EPROCESS structure that represents the process. | [[IoGetCurrentProcess]], [[ObReferenceObjectByHandle]], [[PsGetCurrentProcess]] |

## 반환값

Returns the exit status of the supplied EPROCESS.

## 출처

- Microsoft Learn: [PsGetProcessExitStatus](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetprocessexitstatus)
