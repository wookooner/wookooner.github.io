---
title: "RtlGetAcesBufferSize"
ko: "ACE 버퍼 크기 조회"
kind: function
summary: "RtlGetAcesBufferSize 함수에 대해 설명한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgetacesbuffersize"
---

## 공식 설명

> Learn more about the RtlGetAcesBufferSize function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 최소 지원 | Windows 11, version 24H2 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Acl` | in |  |  |
| `AcesBufferSize` | out |  |  |

## 반환값

RtlGetAcesBufferSize returns STATUS_SUCCESS upon success.

## 출처

- Microsoft Learn: [RtlGetAcesBufferSize](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgetacesbuffersize)
