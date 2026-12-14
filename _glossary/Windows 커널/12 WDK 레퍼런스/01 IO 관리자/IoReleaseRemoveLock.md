---
title: "IoReleaseRemoveLock"
ko: "제거 락 해제"
kind: function
summary: "IoReleaseRemoveLock 루틴은 이전에 IoAcquireRemoveLock을 호출하여 획득한 제거 락을 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioreleaseremovelock"
---

## 공식 설명

> The IoReleaseRemoveLock routine releases a remove lock acquired with a previous call to IoAcquireRemoveLock.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `RemoveLock` | in | Pointer to an IO_REMOVE_LOCK structure that the caller passed to a previous call to IoAcquireRemoveLock. |  |
| `Tag` | in | Pointer to a caller-supplied tag that was passed to a previous call to IoAcquireRemoveLock. |  |

## 출처

- Microsoft Learn: [IoReleaseRemoveLock](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioreleaseremovelock)
