---
title: "PsGetSiloMonitorContextSlot"
ko: "Silo 모니터 컨텍스트 슬롯 조회"
kind: function
summary: "이 루틴은 등록 중에 모니터가 할당한 silo 컨텍스트 슬롯을 반환한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetsilomonitorcontextslot"
---

## 공식 설명

> This routine returns the silo context slot that was allocated by the monitor during the registration.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 1607 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Monitor` | in | A pointer to the silo monitor. |  |

## 반환값

A valid silo context slot.

## 출처

- Microsoft Learn: [PsGetSiloMonitorContextSlot](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetsilomonitorcontextslot)
