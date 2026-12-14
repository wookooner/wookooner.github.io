---
title: "IoAcquireVpbSpinLock"
ko: "VPB 스핀 락 획득"
kind: function
summary: "IoAcquireVpbSpinLock 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[IoReleaseVpbSpinLock]]", "[[IRQL]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioacquirevpbspinlock"
---

## 공식 설명

> Learn more about the IoAcquireVpbSpinLock function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irql` | out | Pointer to a caller-allocated variable in which to save the current IRQL for a subsequent call to IoReleaseVpbSpinLock. | [[IoReleaseVpbSpinLock]], [[IRQL]] |

## 출처

- Microsoft Learn: [IoAcquireVpbSpinLock](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioacquirevpbspinlock)
