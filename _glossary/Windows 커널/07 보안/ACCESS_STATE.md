---
title: "ACCESS_STATE"
ko: "접근 상태"
kind: struct
aliases: ["_ACCESS_STATE", "PACCESS_STATE", "SeCreateAccessState"]
summary: "객체를 여는 동안 요청한 권한, 이미 허용된 권한, 요청자 정보를 모아 두는 구조체. 이름 조회·파스 루틴·접근 검사에 계속 전달된다."
defined_in: "WDK 헤더 · 공개 구조체"
related: ["[[SECURITY_SUBJECT_CONTEXT]]", "[[ACCESS_MASK]]", "[[ObOpenObjectByName]]", "[[Parse procedure]]", "[[Access check]]"]
status: draft
---

## 어떻게 쓰이나

- 주요 필드: `SubjectSecurityContext`([[SECURITY_SUBJECT_CONTEXT]]), `OriginalDesiredAccess`, `RemainingDesiredAccess`, `PreviouslyGrantedAccess`.
- [[ObOpenObjectByName]]이 만들거나 받아서 [[Parse procedure|파스 루틴]](`IopParseDevice`, `ObpParseSymbolicLink`)에 넘긴다. `IRP_MJ_CREATE`에서는 `IrpSp->Parameters.Create.SecurityContext->AccessState`로 볼 수 있다.
- 검사가 진행되면서 허용된 권한이 `RemainingDesiredAccess`에서 `PreviouslyGrantedAccess`로 옮겨진다.

## 헷갈리는 점

- 이 구조체에도 "검사할지 여부"는 없다. 함께 넘어가는 `AccessMode`가 정한다.

## 확인 방법

- `dt nt!_ACCESS_STATE`
