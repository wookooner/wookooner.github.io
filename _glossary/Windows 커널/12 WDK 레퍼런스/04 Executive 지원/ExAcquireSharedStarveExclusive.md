---
title: "ExAcquireSharedStarveExclusive"
ko: "공유 획득(배타 대기 무시)"
kind: function
summary: "ExAcquireSharedStarveExclusive 루틴은 같은 리소스에 대해 대기 중인 배타 접근 시도를 기다리지 않고 지정한 리소스를 공유 접근으로 획득한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquiresharedstarveexclusive"
---

## 공식 설명

> The ExAcquireSharedStarveExclusive routine acquires a given resource for shared access without waiting for any pending attempts to acquire exclusive access to the same resource.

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

ExAcquireSharedStarveExclusive returns TRUE if the requested access is granted.

## 출처

- Microsoft Learn: [ExAcquireSharedStarveExclusive](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquiresharedstarveexclusive)
