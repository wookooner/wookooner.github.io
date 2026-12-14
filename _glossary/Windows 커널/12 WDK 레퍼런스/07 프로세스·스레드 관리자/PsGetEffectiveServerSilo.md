---
title: "PsGetEffectiveServerSilo"
ko: "유효 서버 Silo 조회"
kind: function
summary: "이 루틴은 유효 서버 silo 또는 호스트 silo를 찾을 때까지 Silo의 부모 체인을 순회한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgeteffectiveserversilo"
---

## 공식 설명

> This routine traverses the parent chain of the Silo until finding the effective server silo or host silo.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 1607 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Silo` | in | A pointer to a silo. |  |

## 반환값

The effective server silo.

## 출처

- Microsoft Learn: [PsGetEffectiveServerSilo](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgeteffectiveserversilo)
