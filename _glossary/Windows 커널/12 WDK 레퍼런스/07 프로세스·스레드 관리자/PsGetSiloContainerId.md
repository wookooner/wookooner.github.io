---
title: "PsGetSiloContainerId"
ko: "Silo 컨테이너 ID 조회"
kind: function
summary: "주어진 Silo의 ContainerId를 가져온다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetsilocontainerid"
---

## 공식 설명

> Gets the ContainerId for the given Silo.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | Ntoskrnl.lib |
| 최소 지원 | Windows 10, version 1809 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Silo` | in | A pointer to the Silo being queried. |  |

## 반환값

Returns the GUID identifier for the silo.

## 출처

- Microsoft Learn: [PsGetSiloContainerId](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetsilocontainerid)
