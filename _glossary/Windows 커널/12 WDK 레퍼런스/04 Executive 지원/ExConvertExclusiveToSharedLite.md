---
title: "ExConvertExclusiveToSharedLite"
ko: "배타 획득을 공유로 변환"
kind: function
summary: "ExConvertExclusiveToSharedLite 루틴은 지정한 리소스를 배타 접근으로 획득한 상태에서 공유 접근으로 획득한 상태로 변환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exconvertexclusivetosharedlite"
---

## 공식 설명

> The ExConvertExclusiveToSharedLite routine converts a given resource from acquired for exclusive access to acquired for shared access.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Resource` | in, out | A pointer to the resource for which the access should be converted. |  |

## 출처

- Microsoft Learn: [ExConvertExclusiveToSharedLite](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exconvertexclusivetosharedlite)
