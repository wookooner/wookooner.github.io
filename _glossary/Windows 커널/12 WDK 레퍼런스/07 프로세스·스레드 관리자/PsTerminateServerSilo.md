---
title: "PsTerminateServerSilo"
ko: "서버 Silo 종료"
kind: function
summary: "이 루틴은 지정한 silo를 종료한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psterminateserversilo"
---

## 공식 설명

> This routine terminates the specified silo.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 1607 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ServerSilo` | in | A pointer to the silo being terminated. |  |
| `ExitStatus` |  |  |  |

## 출처

- Microsoft Learn: [PsTerminateServerSilo](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psterminateserversilo)
