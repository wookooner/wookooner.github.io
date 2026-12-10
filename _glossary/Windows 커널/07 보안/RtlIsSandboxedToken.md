---
title: "RtlIsSandboxedToken"
ko: "샌드박스 토큰 판별"
kind: function
aliases: []
summary: "호출자 토큰이 샌드박스(낮은 무결성 등)인지 판단하는 커널 함수. AccessMode가 KernelMode면 무조건 '샌드박스 아님'을 돌려준다."
defined_in: "ntoskrnl.exe (Project Zero 글의 의사코드 기준)"
related: ["[[Symbolic link mitigation]]", "[[Access check]]", "[[Integrity level]]", "[[SECURITY_SUBJECT_CONTEXT]]", "[[PreviousMode]]"]
status: draft
---

## 어떻게 쓰이나

- 인자: [[SECURITY_SUBJECT_CONTEXT]], `AccessMode`.
- `AccessMode == KernelMode`면 바로 FALSE.
- 아니면 Medium 무결성 DACL을 가진 보안 설명자(`SeMediumDaclSd`)에 `READ_CONTROL`로 `SeAccessCheck`를 해 본다. 통과하면 FALSE(샌드박스 아님), 실패하면 TRUE(샌드박스).
- [[Symbolic link mitigation]]처럼 "샌드박스에서 만든 것을 특권 쪽이 쓰지 않게" 하는 완화에서 쓴다.

## 헷갈리는 점

- 결과가 AccessMode에 좌우된다. 커널이 사용자 요청을 KernelMode로 넘기면 샌드박스 프로세스도 "특권"으로 판정되어 완화가 엉뚱하게 동작한다. 원문의 폰트 익스플로잇이 실패한 이유가 이것이다. → [[Access mode mismatch]]
- 여기서 "샌드박스"는 Medium DACL 검사를 통과하지 못하는 토큰이다(예: 낮은 무결성, [[AppContainer]]).

## 확인 방법

- `bp nt!RtlIsSandboxedToken` 후 `r dl` (x64 두 번째 인자 = AccessMode, 0이면 KernelMode).
