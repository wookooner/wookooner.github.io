---
title: "PsIsHostSilo"
ko: "호스트 Silo 여부 확인"
kind: function
summary: "이 루틴은 제공된 Silo가 호스트 silo인지 확인한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psishostsilo"
---

## 공식 설명

> This routine will check if the supplied Silo is the host silo.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 1607 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Silo` | in | The silo to evaluate. |  |

## 반환값

Returns true if the specified silo is the host silo; otherwise, false.

## 출처

- Microsoft Learn: [PsIsHostSilo](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psishostsilo)
