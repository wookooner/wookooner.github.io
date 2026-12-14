---
title: "PsUpdateDiskCounters"
ko: "디스크 I/O 카운터 갱신"
kind: function
summary: "PsUpdateDiskCounters 루틴은 주어진 프로세스의 디스크 I/O 카운터를 갱신한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psupdatediskcounters"
---

## 공식 설명

> The PsUpdateDiskCounters routine updates the disk I/O counters of a given process.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 8. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Process` |  |  |  |
| `BytesRead` |  |  |  |
| `BytesWritten` |  |  |  |
| `ReadOperationCount` |  |  |  |
| `WriteOperationCount` |  |  |  |
| `FlushOperationCount` |  |  |  |

## 출처

- Microsoft Learn: [PsUpdateDiskCounters](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psupdatediskcounters)
