---
title: "ExGetSharedWaiterCount"
ko: "공유 대기자 수 조회"
kind: function
summary: "ExGetSharedWaiterCount 루틴은 지정한 리소스에 대한 공유 접근 대기자의 수를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exgetsharedwaitercount"
---

## 공식 설명

> The ExGetSharedWaiterCount routine returns the number of waiters on shared access to a given resource.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Resource` | in | A pointer to the resource to be tested. |  |

## 반환값

ExGetSharedWaiterCount returns the number of threads currently waiting to acquire the given resource for shared access.

## 출처

- Microsoft Learn: [ExGetSharedWaiterCount](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exgetsharedwaitercount)
