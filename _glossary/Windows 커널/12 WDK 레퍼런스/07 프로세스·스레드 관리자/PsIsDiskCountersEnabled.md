---
title: "PsIsDiskCountersEnabled"
ko: "디스크 카운터 활성 여부"
kind: function
summary: "PsIsDiskCountersEnabled 루틴은 프로세스별 디스크 I/O 카운터의 활성화 상태를 반환한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psisdiskcountersenabled"
---

## 공식 설명

> The enabled state of the per process disk I/O counters is returned by the PsIsDiskCountersEnabled routine.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 8. |

## 반환값

If TRUE, the disk

## 출처

- Microsoft Learn: [PsIsDiskCountersEnabled](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psisdiskcountersenabled)
