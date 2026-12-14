---
title: "IoInitializeRemoveLock"
ko: "제거 락 초기화"
kind: function
summary: "IoInitializeRemoveLock 루틴은 장치 객체의 제거 락을 초기화한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioinitializeremovelock"
---

## 공식 설명

> The IoInitializeRemoveLock routine initializes a remove lock for a device object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Lock` | in | Pointer to a caller-supplied IO_REMOVE_LOCK structure that this routine initializes with information about the lock, including a counter and a synchronization event. |  |
| `Tag` | in | Specifies a tag to identify the creator of the lock. |  |
| `Maxmin` | in | Specifies the maximum number of minutes that this lock should be held. |  |
| `HighWater` | in | Specifies the maximum number of outstanding acquisitions allowed on the lock. |  |

## 출처

- Microsoft Learn: [IoInitializeRemoveLock](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioinitializeremovelock)
