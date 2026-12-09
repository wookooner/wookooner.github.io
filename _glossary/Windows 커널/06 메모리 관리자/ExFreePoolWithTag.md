---
title: "ExFreePoolWithTag"
ko: "풀 해제"
kind: function
aliases: ["ExFreePool"]
summary: "풀 메모리를 해제하는 함수. 할당 때 쓴 태그와 맞는지 확인한다."
defined_in: "ntoskrnl.exe · 익스포트 (wdm.h)"
related: ["[[ExAllocatePool2]]", "[[Kernel pool]]", "[[Use-after-free]]"]
status: draft
---

## 어떻게 쓰이나

- `VOID ExFreePoolWithTag(PVOID P, ULONG Tag);` (`ExFreePool(P)`는 태그 확인 없음)
- 할당 함수: [[ExAllocatePool2]].

## 헷갈리는 점

- 해제 후 포인터를 계속 쓰면 [[Use-after-free]], 두 번 해제하면 이중 해제(`BAD_POOL_CALLER` 0xC2 등). → [[Bug check codes]]
- 해제 후 포인터 변수를 `NULL`로 만드는 습관이 UAF를 줄인다.
