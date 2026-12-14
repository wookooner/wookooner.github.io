---
title: "ExAcquireSharedWaitForExclusive"
ko: "공유 획득(배타 대기 존중)"
kind: function
summary: "ExAcquireSharedWaitForExclusive 루틴은 공유 접근을 허용할 수 있고 배타 대기자가 없으면 지정한 리소스를 공유 접근으로 획득한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquiresharedwaitforexclusive"
---

## 공식 설명

> The ExAcquireSharedWaitForExclusive routine acquires the given resource for shared access if shared access can be granted and there are no exclusive waiters.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Resource` | in, out | A pointer to the resource to be acquired for shared access. |  |
| `Wait` | in | Specifies the routine's behavior whenever the resource cannot be acquired immediately. |  |

## 반환값

ExAcquireSharedWaitForExclusive returns TRUE if the requested access is granted or an exclusive owner releases the resource.

## 출처

- Microsoft Learn: [ExAcquireSharedWaitForExclusive](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquiresharedwaitforexclusive)
