---
title: "ObDereferenceObjectDeferDelete"
ko: "객체 참조 해제(삭제 지연)"
kind: function
summary: "ObDereferenceObjectDeferDelete 루틴은 지정한 객체의 참조 카운트를 감소시키고, 객체 보존 여부를 확인하며, 데드락을 방지한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Object Manager]]"
related: ["[[ObDereferenceObject]]", "[[ObfReferenceObject]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-obdereferenceobjectdeferdelete"
---

## 공식 설명

> The ObDereferenceObjectDeferDelete routine decrements the reference count for the given object, checks for object retention, and avoids deadlocks.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Object` | in | A pointer to the body of the object. |  |

## 출처

- Microsoft Learn: [ObDereferenceObjectDeferDelete](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-obdereferenceobjectdeferdelete)
