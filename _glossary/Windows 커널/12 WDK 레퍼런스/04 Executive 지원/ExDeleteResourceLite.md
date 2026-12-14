---
title: "ExDeleteResourceLite"
ko: "리소스 삭제"
kind: function
summary: "ExDeleteResourceLite 루틴은 지정한 리소스를 시스템의 리소스 리스트에서 삭제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExFreePool]]", "[[ExInitializeResourceLite]]", "[[ExReinitializeResourceLite]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exdeleteresourcelite"
---

## 공식 설명

> The ExDeleteResourceLite routine deletes a given resource from the system's resource list.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Resource` | in, out | A pointer to the caller-supplied storage for the initialized resource variable to be deleted. |  |

## 반환값

ExDeleteResourceLite returns STATUS_SUCCESS if the resource was deleted.

## 출처

- Microsoft Learn: [ExDeleteResourceLite](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exdeleteresourcelite)
