---
title: "PsGetCurrentServerSilo"
ko: "현재 서버 Silo 조회"
kind: function
summary: "이 루틴은 스레드의 유효 서버 silo를 반환한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetcurrentserversilo"
---

## 공식 설명

> This routine returns the effective server silo for the thread.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= DISPATCH_LEVEL |
| 최소 지원 | Windows 10, version 1607 |

## 반환값

A pointer to the current server silo.

## 출처

- Microsoft Learn: [PsGetCurrentServerSilo](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetcurrentserversilo)
