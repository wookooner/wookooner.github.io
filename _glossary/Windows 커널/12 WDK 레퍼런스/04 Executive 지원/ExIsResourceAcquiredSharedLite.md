---
title: "ExIsResourceAcquiredSharedLite"
ko: "리소스 획득 여부(공유/배타)"
kind: function
summary: "ExIsResourceAcquiredSharedLite 루틴은 현재 스레드가 지정한 리소스에 대한 접근 권한(공유 또는 배타)을 가지고 있는지 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exisresourceacquiredsharedlite"
---

## 공식 설명

> The ExIsResourceAcquiredSharedLite routine returns whether the current thread has access (either shared or exclusive) to a given resource.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Resource` | in | A pointer to the resource to be queried. |  |

## 반환값

ExIsResourceAcquiredSharedLite returns the number of times the caller has acquired the given resource for shared or exclusive access.

## 출처

- Microsoft Learn: [ExIsResourceAcquiredSharedLite](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exisresourceacquiredsharedlite)
