---
title: "PsGetCurrentSilo"
ko: "현재 Silo 조회"
kind: function
summary: "이 루틴은 호출 스레드의 현재 silo를 반환한다. 먼저 스레드가 silo에 연결되었는지 확인하고, 그렇지 않으면 스레드가 silo에 속해 있는지 확인한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetcurrentsilo"
---

## 공식 설명

> This routine returns the current silo for the calling thread. First the thread is checked to see if it has been attached to a silo. If not, then the thread is checked to see if it is in a silo.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= DISPATCH_LEVEL |
| 최소 지원 | Windows 10, version 1607 |

## 반환값

A pointer to the ESILO object.

## 출처

- Microsoft Learn: [PsGetCurrentSilo](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetcurrentsilo)
