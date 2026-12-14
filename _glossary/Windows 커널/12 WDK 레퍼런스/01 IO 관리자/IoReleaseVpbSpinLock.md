---
title: "IoReleaseVpbSpinLock"
ko: "VPB 스핀 락 해제"
kind: function
summary: "IoReleaseVpbSpinLock 루틴은 볼륨 매개변수 블록(VPB) 스핀 락을 해제한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioreleasevpbspinlock"
---

## 공식 설명

> The IoReleaseVpbSpinLock routine releases the Volume Parameter Block (VPB) spin lock.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irql` | in | Saved IRQL value returned by IoAcquireVpbSpinLock when the VPB spin lock was acquired. |  |

## 출처

- Microsoft Learn: [IoReleaseVpbSpinLock](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioreleasevpbspinlock)
