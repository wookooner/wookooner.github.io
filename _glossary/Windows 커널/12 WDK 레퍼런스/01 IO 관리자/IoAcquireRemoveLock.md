---
title: "IoAcquireRemoveLock"
ko: "제거 락 획득"
kind: function
summary: "IoAcquireRemoveLock 루틴은 제거 락의 카운트를 증가시켜 연결된 장치 객체를 장치 스택에서 분리하거나 삭제하면 안 됨을 나타낸다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IoInitializeRemoveLock]]", "[[IoReleaseRemoveLock]]", "[[IoReleaseRemoveLockAndWait]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioacquireremovelock"
---

## 공식 설명

> The IoAcquireRemoveLock routine increments the count for a remove lock, indicating that the associated device object should not be detached from the device stack or deleted.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `RemoveLock` | in | Pointer to an IO_REMOVE_LOCK structure that the caller initialized with a previous call to IoInitializeRemoveLock. | [[IoInitializeRemoveLock]] |
| `Tag` | in, optional | Optionally points to a caller-supplied tag that identifies this instance of acquiring the remove lock. | [[IoReleaseRemoveLock]] |

## 출처

- Microsoft Learn: [IoAcquireRemoveLock](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioacquireremovelock)
