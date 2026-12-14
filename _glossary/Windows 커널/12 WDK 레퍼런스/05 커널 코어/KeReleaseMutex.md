---
title: "KeReleaseMutex"
ko: "뮤텍스 객체 해제"
kind: function
summary: "KeReleaseMutex 루틴은 뮤텍스 객체를 해제하며, KeReleaseMutex가 제어를 반환하자마자 호출자가 KeWaitXxx 루틴 중 하나를 호출할지 여부를 지정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeInitializeMutex]]", "[[KeReadStateMutex]]", "[[KeWaitForMultipleObjects]]", "[[KeWaitForSingleObject]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kereleasemutex"
---

## 공식 설명

> The KeReleaseMutex routine releases a mutex object, and specifies whether the caller is to call one of the KeWaitXxx routines as soon as KeReleaseMutex returns control.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Mutex` | in, out | A pointer to an initialized mutex object for which the caller provides the storage. |  |
| `Wait` | in | Specifies whether the call to KeReleaseMutex is to be immediately followed by a call to one of the KeWait*Xxx* routines. | [[KeWaitForMultipleObjects]], [[KeWaitForSingleObject]] |

## 반환값

If the return value is zero, the mutex object was released and attained a state of *signaled*.

## 출처

- Microsoft Learn: [KeReleaseMutex](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kereleasemutex)
