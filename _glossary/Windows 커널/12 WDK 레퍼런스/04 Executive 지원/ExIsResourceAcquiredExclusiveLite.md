---
title: "ExIsResourceAcquiredExclusiveLite"
ko: "리소스 배타 획득 여부"
kind: function
summary: "ExIsResourceAcquiredExclusiveLite 루틴은 현재 스레드가 지정한 리소스에 배타 접근 권한을 가지고 있는지 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exisresourceacquiredexclusivelite"
---

## 공식 설명

> The ExIsResourceAcquiredExclusiveLite routine returns whether the current thread has exclusive access to a given resource.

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

ExIsResourceAcquiredExclusiveLite returns TRUE if the caller already has exclusive access to the given resource.

## 출처

- Microsoft Learn: [ExIsResourceAcquiredExclusiveLite](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exisresourceacquiredexclusivelite)
