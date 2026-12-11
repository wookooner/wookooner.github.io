---
title: "참조 카운트"
ko: "Reference count"
kind: concept
aliases: ["Reference count", "Refcount", "참조 횟수"]
summary: "커널 객체를 몇 군데에서 쓰고 있는지 세는 값. 0이 되면 객체가 해제된다."
related: ["[[OBJECT_HEADER]]", "[[ObReferenceObjectByHandle]]", "[[ObDereferenceObject]]", "[[Use-after-free]]", "[[ObReferenceObject]]"]
status: draft
---

## 어떻게 쓰이나

- [[OBJECT_HEADER]]의 `PointerCount`(포인터 참조)와 `HandleCount`(열린 핸들 수).
- 참조를 얻는 함수: [[ObReferenceObjectByHandle]], `ObReferenceObject`, [[PsLookupProcessByProcessId]] 등 → 다 쓰면 [[ObDereferenceObject]].
- 핸들을 닫으면 `HandleCount`와 `PointerCount`가 함께 줄어든다.

## 헷갈리는 점

- **참조를 덜 내리면** 누수(객체가 영원히 안 사라짐), **더 내리면** 아직 쓰는 객체가 해제 → [[Use-after-free]]. 커널 UAF의 고전적 원인.
- 함수 문서에서 "참조를 올리는지"를 꼭 확인한다. 예: [[PsGetCurrentProcess]]는 올리지 않는다.

## 확인 방법

- `!object <주소>` (PointerCount/HandleCount 표시)
