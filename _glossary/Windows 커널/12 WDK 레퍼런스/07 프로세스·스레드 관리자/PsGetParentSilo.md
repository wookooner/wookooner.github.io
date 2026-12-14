---
title: "PsGetParentSilo"
ko: "부모 Silo 조회"
kind: function
summary: "지정한 작업 객체에 대해 계층에서 가장 가까운 부모 silo를 가져온다."
defined_in: "ntddk.h · NtosKrnl.exe (kernel mode)"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetparentsilo"
---

## 공식 설명

> Retrieves the most immediate parent silo in the hierarchy for a given job object.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode) |
| 최소 지원 | Windows 10, version 1709 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Job` | in, optional | A pointer to an EJOB structure that represents the job object. |  |

## 반환값

A pointer to the parent silo of the job.

## 출처

- Microsoft Learn: [PsGetParentSilo](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetparentsilo)
