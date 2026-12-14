---
title: "ObfReferenceObject"
ko: "객체 참조 카운트 증가"
kind: function
summary: "ObfReferenceObject 루틴은 지정한 객체의 참조 카운트를 증가시킨다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Object Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-obfreferenceobject"
---

## 공식 설명

> The ObfReferenceObject routine increments the reference count to the given object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Object` | in | Pointer to the object. |  |

## 반환값

ObfReferenceObject returns a value that is reserved for system use.

## 출처

- Microsoft Learn: [ObfReferenceObject](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-obfreferenceobject)
