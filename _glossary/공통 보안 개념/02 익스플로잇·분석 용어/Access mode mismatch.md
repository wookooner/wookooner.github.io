---
title: "Access mode mismatch"
ko: "접근 모드 불일치"
kind: bugclass
aliases: ["접근 모드 불일치", "PreviousMode confusion", "OBJ_FORCE_ACCESS_CHECK missing"]
summary: "사용자 요청을 처리하는 커널 코드가 KernelMode로 동작해 접근 검사가 빠지는 버그 유형."
related: ["[[PreviousMode]]", "[[Nt vs Zw]]", "[[OBJECT_ATTRIBUTES]]", "[[ObReferenceObjectByHandle]]", "[[Access check]]", "[[Initiator and Receiver]]", "[[AccessMode]]"]
status: draft
---

## 어떻게 쓰이나

- 예: 드라이버가 사용자에게 받은 경로로 `ZwCreateFile` 같은 함수를 호출하면서 강제 접근 검사를 요청하지 않으면, 커널 호출로 취급되어 필요한 [[Access check|접근 검사]]가 생략될 수 있다. → [[Nt vs Zw]]
- [[ObReferenceObjectByHandle]]에 `Irp->RequestorMode` 대신 `KernelMode`를 넘기는 것도 같은 유형.
- 발신 측은 사용자 요청을 대신해 객체를 열 때 [[OBJECT_ATTRIBUTES]]에 `OBJ_FORCE_ACCESS_CHECK`를 명시한다. 수신 측 `IRP_MJ_CREATE` 핸들러는 `RequestorMode`뿐 아니라 `SL_FORCE_ACCESS_CHECK`도 확인하고, 핸들 기반 API에는 실제 요청자에 맞는 AccessMode를 전달한다.

## 헷갈리는 점

- 메모리 오염 없이 권한 상승으로 이어질 수 있어 크래시가 없을 수도 있다. 단순 크래시 중심 퍼징보다 권한 경계의 데이터 흐름을 보는 코드 리뷰가 중요하다.
- "KernelMode = 신뢰"라는 전제를 어디서 깨는지 데이터 흐름으로 따라가는 것이 핵심이다.
