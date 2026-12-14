---
title: "PsGetProcessStartKey"
ko: "프로세스 시작 키 조회"
kind: function
summary: "이 루틴은 부팅 세션 전체에서 고유한 프로세스 식별자를 생성한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
related: ["[[IoGetCurrentProcess]]", "[[ObReferenceObjectByHandle]]", "[[PsGetCurrentProcess]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetprocessstartkey"
---

## 공식 설명

> This routine generates an identifier for a process which is unique across boot sessions.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= DISPATCH_LEVEL |
| 최소 지원 | Windows 10, version 1703 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Process` | in | A pointer to the EPROCESS structure that represents the process. | [[IoGetCurrentProcess]], [[ObReferenceObjectByHandle]], [[PsGetCurrentProcess]] |

## 반환값

Returns a ULONGLONG specifying a unique identifier for the provided process.

## 출처

- Microsoft Learn: [PsGetProcessStartKey](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetprocessstartkey)
