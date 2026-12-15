---
title: "OBJ_FORCE_ACCESS_CHECK"
ko: "강제 접근 검사 (객체 속성)"
kind: constant
decl: basetypes
aliases: ["OFAC"]
summary: "OBJECT_ATTRIBUTES.Attributes에 넣는 플래그(0x400). 커널 모드에서 연 요청이라도 Object Manager가 이름을 찾는 단계부터 UserMode로 접근 검사를 하게 만든다."
defined_in: "ntdef.h (#define OBJ_FORCE_ACCESS_CHECK 0x00000400L)"
related: ["[[OBJECT_ATTRIBUTES]]", "[[IO_FORCE_ACCESS_CHECK]]", "[[IO_NO_PARAMETER_CHECKING]]", "[[SL_FORCE_ACCESS_CHECK]]", "[[ObOpenObjectByName]]", "[[Access mode mismatch]]"]
status: draft
---

## 어떻게 쓰이나

- 커널 코드가 사용자 요청을 대신해 객체를 열 때(`ZwCreateFile`, `ZwOpenKey`, `IoCreateFile` 등) `InitializeObjectAttributes`의 Attributes에 `OBJ_KERNEL_HANDLE`과 함께 넣는다.
- Object Manager는 이 플래그를 보면 이름 조회 단계에서 AccessMode를 UserMode로 되돌린다. 심볼릭 링크 처리, 파스 루틴 호출, IRP의 `RequestorMode`까지 모두 UserMode 기준이 된다.

## 헷갈리는 점

- "강제 검사" 플래그 셋 중 가장 강하다. INPC보다 우선하고, OFAC가 있으면 Initiator/Receiver가 어떻게 조합되든 안전하다. → [[Initiator and Receiver]]
- IFAC([[IO_FORCE_ACCESS_CHECK]])는 IoCreateFile의 `Options`에, OFAC는 [[OBJECT_ATTRIBUTES]]에 들어간다. 이름도 자리도 다르다.
- 원래는 XP 시절 레지스트리 호출용으로 들어간 플래그다(P0 글).

## 확인 방법

- 호출부 `InitializeObjectAttributes`의 4번째 인자(Attributes)에 0x400이 들어 있는지 본다.
