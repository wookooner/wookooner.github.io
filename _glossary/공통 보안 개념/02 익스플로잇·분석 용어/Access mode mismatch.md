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

- 예: 드라이버가 사용자에게 받은 경로·핸들로 `Zw*` 함수를 부름 → [[PreviousMode]]가 KernelMode가 되어 [[Access check|접근 검사]] 생략 → 사용자가 원래 열 수 없는 파일·키를 연다. → [[Nt vs Zw]]
- [[ObReferenceObjectByHandle]]에 `Irp->RequestorMode` 대신 `KernelMode`를 넘기는 것도 같은 유형.
- 막는 법: [[OBJECT_ATTRIBUTES]]에 `OBJ_FORCE_ACCESS_CHECK`, `IoCreateFileEx`의 `IO_FORCE_ACCESS_CHECK`, AccessMode에 요청자 모드 전달.

## 헷갈리는 점

- 메모리 오염 없이 논리만으로 권한 상승이 되는 유형이라 크래시가 나지 않는다. 퍼징으로는 잘 안 잡히고 코드 리뷰로 찾는다.
- "KernelMode = 신뢰"라는 전제를 어디서 깨는지 데이터 흐름으로 따라가는 것이 핵심이다.
