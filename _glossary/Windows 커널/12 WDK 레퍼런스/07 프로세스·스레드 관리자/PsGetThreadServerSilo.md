---
title: "PsGetThreadServerSilo"
ko: "스레드의 서버 Silo 조회"
kind: function
summary: "주어진 스레드가 silo인지 확인한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetthreadserversilo"
---

## 공식 설명

> Determines whether the given thread is a silo.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | Ntoskrnl.lib |
| 최소 지원 | Windows 10, version 1809 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Thread` | In | A pointer to the thread being examined. |  |

## 반환값

Returns a pointer to the server silo for the thread or NULL.

## 출처

- Microsoft Learn: [PsGetThreadServerSilo](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetthreadserversilo)
