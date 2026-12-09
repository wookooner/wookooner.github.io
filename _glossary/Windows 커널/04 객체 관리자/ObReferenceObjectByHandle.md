---
title: "ObReferenceObjectByHandle"
ko: "핸들로 객체 참조 얻기"
kind: function
summary: "핸들에서 객체 포인터를 얻는 함수. 객체 종류와 접근 권한을 검사하고 참조 카운트를 올린다."
defined_in: "ntoskrnl.exe · 익스포트 (wdm.h)"
related: ["[[HANDLE]]", "[[ObDereferenceObject]]", "[[OBJECT_TYPE]]", "[[PreviousMode]]", "[[Access mode mismatch]]"]
status: draft
---

## 어떻게 쓰이나

- `ObReferenceObjectByHandle(Handle, DesiredAccess, ObjectType, AccessMode, &Object, NULL);`
- `ObjectType`: 기대하는 종류(예: `*PsProcessType`). → [[OBJECT_TYPE]]
- `AccessMode`: `UserMode`면 핸들의 GrantedAccess가 `DesiredAccess`를 포함하는지 검사하고, 커널 핸들을 거부한다. 보통 `Irp->RequestorMode` 또는 `ExGetPreviousMode()`를 넘긴다. → [[PreviousMode]]
- 성공하면 참조 +1 → 다 쓰면 [[ObDereferenceObject]].

## 헷갈리는 점

- 사용자에게 받은 핸들에 `KernelMode`를 넘기면 권한 검사가 빠진다 → [[Access mode mismatch]].
- `ObjectType`을 `NULL`로 넘기면 종류 검사도 빠진다 → [[Type confusion]] 위험.
