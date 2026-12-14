---
title: "IoReleaseRemoveLockAndWait"
ko: "제거 락 해제 및 대기"
kind: function
summary: "IoReleaseRemoveLockAndWait 루틴은 드라이버가 이전에 IoAcquireRemoveLock을 호출하여 획득한 제거 락을 해제하고, 해당 락의 모든 획득이 해제될 때까지 기다린다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioreleaseremovelockandwait"
---

## 공식 설명

> The IoReleaseRemoveLockAndWait routine releases a remove lock that the driver acquired in a previous call to IoAcquireRemoveLock, and waits until all acquisitions of the lock have been released.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `RemoveLock` | in | Pointer to an IO_REMOVE_LOCK structure that the caller passed in a previous call to IoAcquireRemoveLock. |  |
| `Tag` | in | Pointer to a caller-supplied tag that was passed in a previous call to IoAcquireRemoveLock. |  |

## 출처

- Microsoft Learn: [IoReleaseRemoveLockAndWait](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioreleaseremovelockandwait)
