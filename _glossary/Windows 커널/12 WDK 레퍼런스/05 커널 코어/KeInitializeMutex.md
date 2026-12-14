---
title: "KeInitializeMutex"
ko: "뮤텍스 객체 초기화"
kind: function
summary: "KeInitializeMutex 루틴은 뮤텍스 객체를 초기화하고 signaled 상태로 설정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[ExInitializeFastMutex]]", "[[KeReadStateMutex]]", "[[KeReleaseMutex]]", "[[KeWaitForMultipleObjects]]", "[[KeWaitForSingleObject]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializemutex"
---

## 공식 설명

> The KeInitializeMutex routine initializes a mutex object, setting it to a signaled state.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Mutex` | out | Pointer to a mutex object, for which the caller provides the storage. |  |
| `Level` | in | Reserved. |  |

## 출처

- Microsoft Learn: [KeInitializeMutex](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializemutex)
