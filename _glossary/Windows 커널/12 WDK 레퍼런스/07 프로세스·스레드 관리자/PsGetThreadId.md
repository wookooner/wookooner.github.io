---
title: "PsGetThreadId"
ko: "스레드 ID 조회"
kind: function
summary: "이 루틴은 주어진 스레드의 고유 식별자(ID)를 반환한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetthreadid"
---

## 공식 설명

> This routine returns the unique identifier (ID) of a given thread.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= DISPATCH_LEVEL |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Thread` | in | A pointer to an executive thread object structure (ETHREAD). |  |

## 반환값

Returns a HANDLE that is the unique ID of the caller-supplied thread.

## 출처

- Microsoft Learn: [PsGetThreadId](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetthreadid)
