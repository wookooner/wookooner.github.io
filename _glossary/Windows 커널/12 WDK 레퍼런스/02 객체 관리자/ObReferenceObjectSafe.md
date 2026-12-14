---
title: "ObReferenceObjectSafe"
ko: "객체 참조 및 사용 안전성 확인"
kind: function
summary: "ObReferenceObjectSafe 함수는 객체의 참조 카운트를 증가시키고 객체를 사용해도 안전한지 판단하며, 객체가 삭제 중이면 FALSE를, 계속 사용해도 안전하면 TRUE를 반환한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Object Manager]]"
related: ["[[ObReferenceObject]]", "[[ObReferenceObjectWithTag]]", "[[ObReferenceObjectByPointerWithTag]]", "[[ObReferenceObjectByPointer]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-obreferenceobjectsafe"
---

## 공식 설명

> The ObReferenceObjectSafe function increments the reference count for an object and determines if it is safe to use the object. It returns FALSE if the object is being deleted or TRUE if it's safe to use the object further.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Object` |  |  |  |

## 반환값

ObReferenceObjectSafe returns one of the following values: Return Value|Meaning ---|-- TRUE |The object was successfully referenced and safe to use.

## 출처

- Microsoft Learn: [ObReferenceObjectSafe](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-obreferenceobjectsafe)
